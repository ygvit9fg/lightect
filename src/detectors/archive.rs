//! Detector 3: archive sanity checks. Nothing is ever decompressed:
//! for ZIP we read only the central directory (the table of contents),
//! for gzip only the 4-byte size footer. A zip bomb cannot hurt us this way.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};

use crate::detector::{Detector, Finding, ScanContext, Severity};
use crate::detectors::magic::{sniff, Kind};
use crate::output::human_size;

type Raw = (Severity, String, String);

const MAX_CD_BYTES: u64 = 32 * 1024 * 1024;
const MAX_ENTRIES: usize = 500_000;
const MAX_SYMLINK_READS: usize = 64;
const GIB: u64 = 1024 * 1024 * 1024;

/// Containers that legitimately hold code/binaries; skip the "executable inside" rules.
const CODE_CONTAINERS: &[&str] = &[
    "jar", "war", "apk", "aab", "ipa", "docx", "xlsx", "pptx", "odt", "ods", "odp", "epub",
];
const MAC_RISKY_EXT: &[&str] = &["command", "pkg", "dmg", "mpkg", "workflow"];
const OTHER_RISKY_EXT: &[&str] = &[
    "exe", "dll", "scr", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "hta", "lnk",
    "msi", "com", "jar", "sh",
];
const NESTED_EXT: &[&str] = &["zip", "gz", "tgz", "7z", "rar", "tar", "bz2", "xz", "zst"];

#[derive(Debug)]
struct Entry {
    name: String,
    flags: u16,
    method: u16,
    comp: u64,
    uncomp: u64,
    offset: u64,
    made_by: u16,
    ext_attr: u32,
}

impl Entry {
    fn unix_mode(&self) -> Option<u32> {
        (self.made_by >> 8 == 3).then_some(self.ext_attr >> 16)
    }
    fn is_symlink(&self) -> bool {
        self.unix_mode().map_or(false, |m| m & 0o170000 == 0o120000)
    }
    fn has_exec_bit(&self) -> bool {
        self.unix_mode()
            .map_or(false, |m| m & 0o170000 == 0o100000 && m & 0o111 != 0)
    }
    fn is_dir(&self) -> bool {
        self.name.ends_with('/')
    }
}

// ----------------------------------------------------------- ZIP parsing ---

struct Eocd {
    pos: u64,
    cd_size: u64,
    cd_offset: u64,
}

fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn le64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

fn read_at<R: Read + Seek>(r: &mut R, off: u64, n: usize) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; n];
    r.seek(SeekFrom::Start(off))?;
    r.read_exact(&mut buf)?;
    Ok(buf)
}

fn find_eocd<R: Read + Seek>(r: &mut R, size: u64) -> io::Result<Option<Eocd>> {
    const EOCD: usize = 22;
    if size < EOCD as u64 {
        return Ok(None);
    }
    let tail = size.min(65_535 + EOCD as u64);
    let start = size - tail;
    let buf = read_at(r, start, tail as usize)?;
    for i in (0..=buf.len() - EOCD).rev() {
        if &buf[i..i + 4] != b"PK\x05\x06" {
            continue;
        }
        let comment = le16(&buf, i + 20) as u64;
        let pos = start + i as u64;
        if pos + EOCD as u64 + comment > size {
            continue;
        }
        let entries = le16(&buf, i + 10);
        let mut cd_size = le32(&buf, i + 12) as u64;
        let mut cd_offset = le32(&buf, i + 16) as u64;
        let mut zip64_pos = None;
        if entries == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_offset == 0xFFFF_FFFF {
            // ZIP64: locator sits right before the EOCD.
            if pos >= 20 {
                let loc = read_at(r, pos - 20, 20)?;
                if &loc[0..4] == b"PK\x06\x07" {
                    let off64 = le64(&loc, 8);
                    if off64 + 56 <= size {
                        let rec = read_at(r, off64, 56)?;
                        if &rec[0..4] == b"PK\x06\x06" {
                            cd_size = le64(&rec, 40);
                            cd_offset = le64(&rec, 48);
                            zip64_pos = Some(off64);
                        }
                    }
                }
            }
        }
        return Ok(Some(Eocd { pos: zip64_pos.unwrap_or(pos), cd_size, cd_offset }));
    }
    Ok(None)
}

fn parse_central_directory(buf: &[u8]) -> Vec<Entry> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 46 <= buf.len() && out.len() < MAX_ENTRIES {
        if &buf[i..i + 4] != b"PK\x01\x02" {
            break;
        }
        let made_by = le16(buf, i + 4);
        let flags = le16(buf, i + 8);
        let method = le16(buf, i + 10);
        let mut comp = le32(buf, i + 20) as u64;
        let mut uncomp = le32(buf, i + 24) as u64;
        let nlen = le16(buf, i + 28) as usize;
        let xlen = le16(buf, i + 30) as usize;
        let clen = le16(buf, i + 32) as usize;
        let ext_attr = le32(buf, i + 38);
        let mut offset = le32(buf, i + 42) as u64;
        let (nend, xend) = (i + 46 + nlen, i + 46 + nlen + xlen);
        let end = xend + clen;
        if end > buf.len() {
            break;
        }
        // ZIP64 extra field (id 0x0001): values appear only for saturated fields, in this order.
        let (need_un, need_co, need_off) =
            (uncomp == 0xFFFF_FFFF, comp == 0xFFFF_FFFF, offset == 0xFFFF_FFFF);
        if need_un || need_co || need_off {
            let extra = &buf[nend..xend];
            let mut j = 0;
            while j + 4 <= extra.len() {
                let id = le16(extra, j);
                let len = le16(extra, j + 2) as usize;
                let data = &extra[j + 4..(j + 4 + len).min(extra.len())];
                if id == 1 {
                    let mut k = 0;
                    for (needed, slot) in
                        [(need_un, &mut uncomp), (need_co, &mut comp), (need_off, &mut offset)]
                    {
                        if needed && k + 8 <= data.len() {
                            *slot = le64(data, k);
                            k += 8;
                        }
                    }
                }
                j += 4 + len;
            }
        }
        out.push(Entry {
            name: String::from_utf8_lossy(&buf[i + 46..nend]).into_owned(),
            flags,
            method,
            comp,
            uncomp,
            offset,
            made_by,
            ext_attr,
        });
        i = end;
    }
    out
}

fn is_spoofy(name: &str) -> bool {
    name.chars().any(|c| {
        c < ' ' || c == '\x7f' || ('\u{202A}'..='\u{202E}').contains(&c)
            || ('\u{2066}'..='\u{2069}').contains(&c)
    })
}

fn escapes(path: &str) -> bool {
    let p = path.replace('\\', "/");
    let drive = p.len() >= 2 && p.as_bytes()[1] == b':' && p.as_bytes()[0].is_ascii_alphabetic();
    p.starts_with('/') || drive || p.split('/').any(|c| c == "..")
}

fn ext_of(name: &str) -> Option<String> {
    let file = name.rsplit('/').next()?;
    let (_, e) = file.rsplit_once('.')?;
    Some(e.to_ascii_lowercase())
}

fn sample(v: &[String]) -> String {
    let mut s = v.iter().take(5).map(|x| format!("'{x}'")).collect::<Vec<_>>().join(", ");
    if v.len() > 5 {
        s.push_str(&format!(" and {} more", v.len() - 5));
    }
    s
}

/// Read the target of a stored (uncompressed) symlink entry.
fn symlink_target<R: Read + Seek>(r: &mut R, e: &Entry, shift: u64, size: u64) -> Option<String> {
    if e.method != 0 || e.flags & 1 != 0 || e.comp > 4096 {
        return None;
    }
    let lh = e.offset.checked_add(shift)?;
    if lh + 30 > size {
        return None;
    }
    let h = read_at(r, lh, 30).ok()?;
    if &h[0..4] != b"PK\x03\x04" {
        return None;
    }
    let data_pos = lh + 30 + le16(&h, 26) as u64 + le16(&h, 28) as u64;
    if data_pos + e.comp > size {
        return None;
    }
    let d = read_at(r, data_pos, e.comp as usize).ok()?;
    Some(String::from_utf8_lossy(&d).into_owned())
}

pub fn analyze_zip<R: Read + Seek>(
    r: &mut R,
    size: u64,
    container_ext: Option<&str>,
) -> io::Result<Vec<Raw>> {
    let mut out: Vec<Raw> = Vec::new();
    let Some(eocd) = find_eocd(r, size)? else { return Ok(out) };
    if eocd.cd_size == 0 {
        return Ok(out);
    }
    if eocd.cd_size > MAX_CD_BYTES {
        out.push((
            Severity::Medium,
            "Oversized ZIP table of contents".into(),
            format!(
                "The central directory is {} (limit {}); it was not analysed. \
                 Zip bombs and fuzzers sometimes use millions of entries.",
                human_size(eocd.cd_size),
                human_size(MAX_CD_BYTES)
            ),
        ));
        return Ok(out);
    }

    // Normal case: offset from the EOCD is right. With prepended data (SFX, polyglot) it is shifted.
    let candidates = [eocd.cd_offset, eocd.pos.saturating_sub(eocd.cd_size)];
    let mut cd_pos = None;
    for p in candidates {
        if p + eocd.cd_size <= size && read_at(r, p, 4).map_or(false, |b| b == b"PK\x01\x02") {
            cd_pos = Some(p);
            break;
        }
    }
    let Some(cd_pos) = cd_pos else {
        out.push((
            Severity::Low,
            "ZIP table of contents unreadable".into(),
            "The central directory could not be located; the archive is damaged or unusual.".into(),
        ));
        return Ok(out);
    };
    let shift = cd_pos.saturating_sub(eocd.cd_offset);
    if shift > 0 {
        out.push((
            Severity::Medium,
            "Data before the start of the ZIP".into(),
            format!(
                "{shift} bytes precede the archive (self-extractor or a polyglot file \
                 that is two formats at once)."
            ),
        ));
    }

    let buf = read_at(r, cd_pos, eocd.cd_size as usize)?;
    let entries = parse_central_directory(&buf);
    if entries.is_empty() {
        return Ok(out);
    }

    // --- size / bomb checks (from metadata only) ---
    let total_un: u128 = entries.iter().map(|e| e.uncomp as u128).sum();
    let total_un = total_un.min(u64::MAX as u128) as u64;
    let ratio = total_un as f64 / size.max(1) as f64;
    if total_un >= 100 * GIB {
        out.push((
            Severity::High,
            "Archive expands to an enormous size".into(),
            format!(
                "Entries declare {} uncompressed from a {} file (ratio {ratio:.0}:1). \
                 Extracting could fill your disk; do not unpack it blindly.",
                human_size(total_un),
                human_size(size)
            ),
        ));
    } else if total_un >= GIB && ratio >= 100.0 {
        out.push((
            Severity::Medium,
            "Very high compression ratio".into(),
            format!(
                "Entries declare {} uncompressed from a {} file (ratio {ratio:.0}:1). \
                 Check free disk space before extracting (could be a zeroed disk image, or a bomb).",
                human_size(total_un),
                human_size(size)
            ),
        ));
    }
    if entries.len() >= 100_000 {
        out.push((
            Severity::Medium,
            "Huge number of entries".into(),
            format!("{} entries. Extracting this many files can freeze a machine.", entries.len()),
        ));
    } else if entries.len() >= 10_000 {
        out.push((
            Severity::Low,
            "Many entries".into(),
            format!("{} entries in the archive.", entries.len()),
        ));
    }

    // --- overlapping entries (non-recursive zip bombs) ---
    let mut spans: Vec<(u64, u64)> = entries
        .iter()
        .map(|e| (e.offset, e.offset + 30 + e.name.len() as u64 + e.comp))
        .collect();
    spans.sort_unstable();
    let overlaps = spans.windows(2).filter(|w| w[1].0 < w[0].1).count();
    if overlaps > 0 {
        out.push((
            Severity::High,
            "Overlapping ZIP entries".into(),
            format!(
                "{overlaps} entries share bytes with another entry. Normal archivers never do this; \
                 it is the trick behind zip bombs that expand to gigabytes from a few kilobytes."
            ),
        ));
    }

    // --- names ---
    let mut escaping = Vec::new();
    let mut spoofy = Vec::new();
    let mut seen: HashMap<&str, u32> = HashMap::new();
    for e in &entries {
        if escapes(&e.name) {
            escaping.push(e.name.clone());
        }
        if is_spoofy(&e.name) {
            spoofy.push(e.name.escape_debug().to_string());
        }
        *seen.entry(e.name.as_str()).or_insert(0) += 1;
    }
    if !escaping.is_empty() {
        out.push((
            Severity::High,
            "Path traversal (zip slip)".into(),
            format!(
                "Entries with absolute paths or '..': {}. A careless extractor would write \
                 outside the target folder.",
                sample(&escaping)
            ),
        ));
    }
    if !spoofy.is_empty() {
        out.push((
            Severity::Medium,
            "Control or direction-override characters in names".into(),
            format!("{}. Used to disguise file names.", sample(&spoofy)),
        ));
    }
    let mut dups: Vec<String> =
        seen.iter().filter(|(n, c)| **c > 1 && !n.ends_with('/')).map(|(n, _)| n.to_string()).collect();
    dups.sort();
    if !dups.is_empty() {
        out.push((
            Severity::Medium,
            "Duplicate entry names".into(),
            format!("The same path appears more than once: {}.", sample(&dups)),
        ));
    }

    // --- symlinks ---
    let links: Vec<&Entry> = entries.iter().filter(|e| e.is_symlink()).collect();
    if !links.is_empty() {
        let mut bad = Vec::new();
        let mut plain = Vec::new();
        for (i, e) in links.iter().enumerate() {
            let target = if i < MAX_SYMLINK_READS { symlink_target(r, e, shift, size) } else { None };
            match target {
                Some(t) if escapes(&t) => bad.push(format!("{} -> {}", e.name, t)),
                Some(t) => plain.push(format!("{} -> {}", e.name, t)),
                None => plain.push(e.name.clone()),
            }
        }
        if !bad.is_empty() {
            out.push((
                Severity::High,
                "Symlink pointing outside the archive".into(),
                format!("{}. Extracting can expose or overwrite files elsewhere.", sample(&bad)),
            ));
        }
        if !plain.is_empty() {
            out.push((
                Severity::Low,
                "Archive contains symlinks".into(),
                format!("{}.", sample(&plain)),
            ));
        }
    }

    // --- content hints ---
    let macros: Vec<String> = entries
        .iter()
        .filter(|e| e.name.to_ascii_lowercase().ends_with("vbaproject.bin"))
        .map(|e| e.name.clone())
        .collect();
    if !macros.is_empty() {
        out.push((
            Severity::Medium,
            "Office VBA macros".into(),
            format!("Found {}. Macros can run code when the document is opened.", sample(&macros)),
        ));
    }
    if entries.iter().any(|e| e.flags & 1 != 0) {
        let n = entries.iter().filter(|e| e.flags & 1 != 0).count();
        out.push((
            Severity::Info,
            "Encrypted entries".into(),
            format!("{n} entries are password-protected; their contents cannot be inspected."),
        ));
    }
    let nested: Vec<String> = entries
        .iter()
        .filter(|e| !e.is_dir() && ext_of(&e.name).map_or(false, |x| NESTED_EXT.contains(&x.as_str())))
        .map(|e| e.name.clone())
        .collect();
    if !nested.is_empty() {
        out.push((
            Severity::Low,
            "Nested archives".into(),
            format!("{}. Each layer multiplies the extracted size.", sample(&nested)),
        ));
    }

    let skip_exec = container_ext.map_or(false, |e| CODE_CONTAINERS.contains(&e));
    if !skip_exec {
        let mut mac = Vec::new();
        let mut other = Vec::new();
        let mut exec_bit = Vec::new();
        for e in entries.iter().filter(|e| !e.is_dir()) {
            let lower = e.name.to_ascii_lowercase();
            let ext = ext_of(&e.name);
            if lower.contains(".app/")
                || lower.contains("launchagents/")
                || lower.contains("launchdaemons/")
                || ext.as_deref().map_or(false, |x| MAC_RISKY_EXT.contains(&x))
            {
                mac.push(e.name.clone());
            } else if ext.as_deref().map_or(false, |x| OTHER_RISKY_EXT.contains(&x)) {
                other.push(e.name.clone());
            } else if e.has_exec_bit() {
                exec_bit.push(e.name.clone());
            }
        }
        if !mac.is_empty() {
            out.push((
                Severity::Medium,
                "macOS app / installer / persistence files inside".into(),
                format!("{}. (.app bundles, .command, .pkg, .dmg, LaunchAgents)", sample(&mac)),
            ));
        }
        if !other.is_empty() {
            out.push((
                Severity::Low,
                "Executable or script files inside".into(),
                format!("{}.", sample(&other)),
            ));
        }
        if !exec_bit.is_empty() {
            out.push((
                Severity::Info,
                "Files marked executable".into(),
                format!("{}. Normal for challenge binaries; do not run them on your host.", sample(&exec_bit)),
            ));
        }
    }
    Ok(out)
}

// ------------------------------------------------------------------ gzip ---

pub fn analyze_gzip<R: Read + Seek>(r: &mut R, size: u64) -> io::Result<Vec<Raw>> {
    if size < 18 {
        return Ok(vec![]);
    }
    let f = read_at(r, size - 4, 4)?;
    let isize = le32(&f, 0) as u64; // uncompressed size mod 2^32
    let ratio = isize as f64 / size as f64;
    if isize >= GIB && ratio >= 100.0 {
        return Ok(vec![(
            Severity::Medium,
            "Very high gzip compression ratio".into(),
            format!(
                "The footer declares at least {} uncompressed (size is stored mod 4 GiB, so \
                 the real size may be larger) from a {} file. Check free disk space before extracting.",
                human_size(isize),
                human_size(size)
            ),
        )]);
    }
    Ok(vec![])
}

// -------------------------------------------------------------- detector ---

pub struct ArchiveChecks;

impl Detector for ArchiveChecks {
    fn name(&self) -> &'static str {
        "archive"
    }

    fn run(&self, ctx: &ScanContext) -> anyhow::Result<Vec<Finding>> {
        let kind = match sniff(&ctx.header) {
            Some(k @ (Kind::Zip | Kind::Gzip)) => k,
            _ => return Ok(vec![]),
        };
        let mut f = File::open(&ctx.path)?;
        let raw = match kind {
            Kind::Zip => analyze_zip(&mut f, ctx.size, ctx.extension.as_deref())?,
            _ => analyze_gzip(&mut f, ctx.size)?,
        };
        Ok(raw
            .into_iter()
            .map(|(severity, title, detail)| Finding { detector: self.name(), severity, title, detail })
            .collect())
    }
}

// ------------------------------------------------------------------ tests ---

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    struct E<'a> {
        name: &'a str,
        data: &'a [u8],
        mode: Option<u32>,
        fake_uncomp: Option<u32>,
        flags: u16,
        force_offset: Option<u32>,
    }
    impl<'a> E<'a> {
        fn new(name: &'a str, data: &'a [u8]) -> Self {
            Self { name, data, mode: None, fake_uncomp: None, flags: 0, force_offset: None }
        }
    }

    fn build(entries: &[E]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for e in entries {
            let off = out.len() as u32;
            let (n, d) = (e.name.as_bytes(), e.data);
            out.extend(b"PK\x03\x04");
            out.extend([20, 0]);
            out.extend(e.flags.to_le_bytes());
            out.extend([0, 0]); // method: stored
            out.extend([0u8; 8]); // time, date, crc
            out.extend((d.len() as u32).to_le_bytes());
            out.extend((d.len() as u32).to_le_bytes());
            out.extend((n.len() as u16).to_le_bytes());
            out.extend([0, 0]);
            out.extend(n);
            out.extend(d);

            cd.extend(b"PK\x01\x02");
            cd.extend(((3u16 << 8) | 20).to_le_bytes());
            cd.extend([20, 0]);
            cd.extend(e.flags.to_le_bytes());
            cd.extend([0, 0]);
            cd.extend([0u8; 8]);
            cd.extend((d.len() as u32).to_le_bytes());
            cd.extend(e.fake_uncomp.unwrap_or(d.len() as u32).to_le_bytes());
            cd.extend((n.len() as u16).to_le_bytes());
            cd.extend([0u8; 8]); // extra, comment len, disk, int attrs
            cd.extend((e.mode.unwrap_or(0o100644) << 16).to_le_bytes());
            cd.extend(e.force_offset.unwrap_or(off).to_le_bytes());
            cd.extend(n);
        }
        let cd_off = out.len() as u32;
        let cd_len = cd.len() as u32;
        out.extend(cd);
        out.extend(b"PK\x05\x06");
        out.extend([0u8; 4]);
        out.extend((entries.len() as u16).to_le_bytes());
        out.extend((entries.len() as u16).to_le_bytes());
        out.extend(cd_len.to_le_bytes());
        out.extend(cd_off.to_le_bytes());
        out.extend([0, 0]);
        out
    }

    fn analyze(entries: &[E]) -> Vec<Raw> {
        let z = build(entries);
        analyze_zip(&mut Cursor::new(z.clone()), z.len() as u64, Some("zip")).unwrap()
    }
    fn has(r: &[Raw], sev: Severity, needle: &str) -> bool {
        r.iter().any(|(s, t, _)| *s == sev && t.contains(needle))
    }

    #[test]
    fn clean_zip_has_no_findings() {
        let r = analyze(&[E::new("a.txt", b"hello"), E::new("dir/", b""), E::new("dir/b.txt", b"x")]);
        assert!(r.is_empty(), "{r:?}");
    }

    #[test]
    fn zip_slip() {
        assert!(has(&analyze(&[E::new("../evil.txt", b"x")]), Severity::High, "traversal"));
        assert!(has(&analyze(&[E::new("/etc/cron.d/x", b"x")]), Severity::High, "traversal"));
        assert!(has(&analyze(&[E::new("C:\\Windows\\x", b"x")]), Severity::High, "traversal"));
        assert!(has(&analyze(&[E::new("a\\..\\..\\x", b"x")]), Severity::High, "traversal"));
    }

    #[test]
    fn symlinks() {
        let mut bad = E::new("link", b"../../etc/passwd");
        bad.mode = Some(0o120777);
        assert!(has(&analyze(&[bad]), Severity::High, "Symlink pointing outside"));
        let mut ok = E::new("link", b"file.txt");
        ok.mode = Some(0o120777);
        let r = analyze(&[ok]);
        assert!(has(&r, Severity::Low, "symlinks") && !has(&r, Severity::High, "Symlink"));
    }

    #[test]
    fn overlapping_entries() {
        let a = E::new("a", b"some data here");
        let mut b = E::new("b", b"some data here");
        b.force_offset = Some(0);
        assert!(has(&analyze(&[a, b]), Severity::High, "Overlapping"));
    }

    #[test]
    fn declared_size_bomb() {
        let mk = |n: usize| -> Vec<Raw> {
            let entries: Vec<E> = (0..n)
                .map(|i| {
                    let name: &'static str = Box::leak(format!("f{i}").into_boxed_str());
                    let mut e = E::new(name, b"x");
                    e.fake_uncomp = Some(0xFFFF_FF00);
                    e
                })
                .collect();
            analyze(&entries)
        };
        assert!(has(&mk(4), Severity::Medium, "compression ratio")); // ~16 GiB
        assert!(has(&mk(30), Severity::High, "enormous")); // ~120 GiB
    }

    #[test]
    fn duplicates_macros_exec_spoof_encrypted() {
        let r = analyze(&[E::new("x", b"1"), E::new("x", b"2")]);
        assert!(has(&r, Severity::Medium, "Duplicate"));
        let r = analyze(&[E::new("word/vbaProject.bin", b"1")]);
        assert!(has(&r, Severity::Medium, "VBA"));
        let mut run = E::new("challenge", b"\x7fELF");
        run.mode = Some(0o100755);
        assert!(has(&analyze(&[run]), Severity::Info, "executable"));
        let r = analyze(&[E::new("Evil.app/Contents/MacOS/x", b"1")]);
        assert!(has(&r, Severity::Medium, "macOS"));
        let r = analyze(&[E::new("photo\u{202E}gpj.exe", b"1")]);
        assert!(has(&r, Severity::Medium, "direction-override"));
        let mut enc = E::new("s.txt", b"1");
        enc.flags = 1;
        assert!(has(&analyze(&[enc]), Severity::Info, "Encrypted"));
    }

    #[test]
    fn code_containers_skip_exec_rules() {
        let z = build(&[E::new("classes.dex", b"1"), E::new("lib/tool.sh", b"1")]);
        let r = analyze_zip(&mut Cursor::new(z.clone()), z.len() as u64, Some("apk")).unwrap();
        assert!(r.is_empty(), "{r:?}");
    }

    #[test]
    fn prepended_data_is_reported_and_still_parsed() {
        let mut z = b"JUNKJUNKJUNK".to_vec();
        z.extend(build(&[E::new("../x", b"1")]));
        let r = analyze_zip(&mut Cursor::new(z.clone()), z.len() as u64, None).unwrap();
        assert!(has(&r, Severity::Medium, "before the start"));
        assert!(has(&r, Severity::High, "traversal"));
    }

    #[test]
    fn gzip_footer_ratio() {
        let mut g = vec![0x1F, 0x8B];
        g.extend(vec![0u8; 100]);
        g.extend((3u32 * 1024 * 1024 * 1024).to_le_bytes());
        let r = analyze_gzip(&mut Cursor::new(g.clone()), g.len() as u64).unwrap();
        assert!(has(&r, Severity::Medium, "gzip"));
    }
}
