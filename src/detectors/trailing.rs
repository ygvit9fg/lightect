//! Detector 2: data hiding after the logical end of a file.
//!
//! For PNG, JPEG, GIF, PDF and ZIP we locate where the format says the file
//! ends and report anything that follows (classic CTF / stego / polyglot trick).
//! Nothing is loaded fully: we walk chunk headers and seek, or search from the
//! end, so multi-GB files stay cheap.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};

use crate::detector::{Detector, Finding, ScanContext, Severity};
use crate::detectors::entropy::shannon;
use crate::detectors::magic::{sniff, Kind};

/// How much of the trailing data we read for the preview/entropy.
const TAIL_SAMPLE: u64 = 1024 * 1024;
const MAX_STEPS: usize = 1_000_000;

#[derive(Debug, Default, PartialEq)]
pub struct Layout {
    /// Offset right after the format's own end marker, if found.
    pub end: Option<u64>,
    /// Unusual PNG chunk names (potential carriers).
    pub odd_chunks: Vec<String>,
}

// ---------------------------------------------------------------- walker ---

struct Walker<R: Read + Seek> {
    r: BufReader<R>,
    pos: u64,
}

impl<R: Read + Seek> Walker<R> {
    fn new(r: R) -> Self {
        Self { r: BufReader::with_capacity(64 * 1024, r), pos: 0 }
    }
    fn seek_to(&mut self, pos: u64) -> io::Result<()> {
        self.r.seek(SeekFrom::Start(pos))?;
        self.pos = pos;
        Ok(())
    }
    fn read_n<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        let mut b = [0u8; N];
        self.r.read_exact(&mut b)?;
        self.pos += N as u64;
        Ok(b)
    }
    fn skip(&mut self, n: u64) -> io::Result<()> {
        self.r.seek_relative(n as i64)?;
        self.pos += n;
        Ok(())
    }
}

// ------------------------------------------------------------------- PNG ---

const PNG_KNOWN: &[&str] = &[
    "IHDR", "PLTE", "IDAT", "IEND", "cHRM", "gAMA", "iCCP", "sBIT", "sRGB", "bKGD", "hIST",
    "tRNS", "pHYs", "sPLT", "tIME", "iTXt", "tEXt", "zTXt", "eXIf", "acTL", "fcTL", "fdAT",
    "cICP", "mDCV", "cLLI", "oFFs", "pCAL", "sCAL", "gIFg", "gIFx",
    // Well-known vendor chunks, harmless and very common:
    "iDOT", // Apple: multithreaded decoding hint (macOS/iOS screenshots)
    "caBX", // C2PA / Content Credentials manifest (Adobe, AI image generators)
    "vpAg", // ImageMagick: virtual page
];

fn png<R: Read + Seek>(r: R, size: u64) -> io::Result<Layout> {
    let mut w = Walker::new(r);
    w.seek_to(8)?; // signature already checked by the caller
    let mut layout = Layout::default();
    for _ in 0..MAX_STEPS {
        let hdr = w.read_n::<8>()?;
        let len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as u64;
        let name = String::from_utf8_lossy(&hdr[4..8]).into_owned();
        if !PNG_KNOWN.contains(&name.as_str())
            && layout.odd_chunks.len() < 8
            && !layout.odd_chunks.contains(&name)
        {
            layout.odd_chunks.push(name.clone());
        }
        let next = w.pos + len + 4; // data + CRC
        if next > size {
            return Ok(layout); // truncated / lying length
        }
        if &hdr[4..8] == b"IEND" {
            layout.end = Some(next);
            return Ok(layout);
        }
        w.skip(len + 4)?;
    }
    Ok(layout)
}

// ------------------------------------------------------------------ JPEG ---

/// Streams entropy-coded data after an SOS header and returns the offset of
/// the next real marker (FF xx where xx is not 00 / RSTn / FF).
fn jpeg_scan_entropy<R: Read + Seek>(w: &mut Walker<R>, from: u64) -> io::Result<Option<u64>> {
    w.seek_to(from)?;
    let mut prev_ff = false;
    loop {
        let (found, used) = {
            let buf = w.r.fill_buf()?;
            if buf.is_empty() {
                return Ok(None);
            }
            let mut found = None;
            for (i, &b) in buf.iter().enumerate() {
                if prev_ff {
                    if b == 0x00 || (0xD0..=0xD7).contains(&b) {
                        prev_ff = false;
                    } else if b != 0xFF {
                        found = Some(w.pos + i as u64 - 1);
                        break;
                    } // b == 0xFF: fill byte, still "after FF"
                } else if b == 0xFF {
                    prev_ff = true;
                }
            }
            (found, buf.len())
        };
        if let Some(p) = found {
            return Ok(Some(p));
        }
        w.r.consume(used);
        w.pos += used as u64;
    }
}

fn jpeg<R: Read + Seek>(r: R, size: u64) -> io::Result<Layout> {
    let mut w = Walker::new(r);
    w.seek_to(2)?; // after SOI
    for _ in 0..MAX_STEPS {
        let [a, m] = w.read_n::<2>()?;
        let mpos = w.pos - 2;
        if a != 0xFF {
            return Ok(Layout::default());
        }
        match m {
            0xFF => w.seek_to(mpos + 1)?, // fill byte
            0xD9 => return Ok(Layout { end: Some(mpos + 2), ..Default::default() }),
            0x00 | 0x01 | 0xD0..=0xD8 => {} // standalone markers
            _ => {
                let len = u16::from_be_bytes(w.read_n::<2>()?) as u64;
                let seg_end = mpos + 2 + len;
                if len < 2 || seg_end > size {
                    return Ok(Layout::default());
                }
                if m == 0xDA {
                    match jpeg_scan_entropy(&mut w, seg_end)? {
                        Some(next) => w.seek_to(next)?,
                        None => return Ok(Layout::default()),
                    }
                } else {
                    w.skip(len - 2)?;
                }
            }
        }
    }
    Ok(Layout::default())
}

// ------------------------------------------------------------------- GIF ---

fn gif_skip_subblocks<R: Read + Seek>(w: &mut Walker<R>) -> io::Result<()> {
    loop {
        let [n] = w.read_n::<1>()?;
        if n == 0 {
            return Ok(());
        }
        w.skip(n as u64)?;
    }
}

fn gif<R: Read + Seek>(r: R, _size: u64) -> io::Result<Layout> {
    let mut w = Walker::new(r);
    let head = w.read_n::<13>()?; // header(6) + logical screen descriptor(7)
    if head[10] & 0x80 != 0 {
        w.skip(3 * (1u64 << ((head[10] & 7) + 1)))?;
    }
    for _ in 0..MAX_STEPS {
        let [b] = w.read_n::<1>()?;
        match b {
            0x3B => return Ok(Layout { end: Some(w.pos), ..Default::default() }),
            0x21 => {
                w.read_n::<1>()?; // extension label
                gif_skip_subblocks(&mut w)?;
            }
            0x2C => {
                let d = w.read_n::<9>()?; // image descriptor
                if d[8] & 0x80 != 0 {
                    w.skip(3 * (1u64 << ((d[8] & 7) + 1)))?;
                }
                w.read_n::<1>()?; // LZW minimum code size
                gif_skip_subblocks(&mut w)?;
            }
            _ => return Ok(Layout::default()),
        }
    }
    Ok(Layout::default())
}

// ------------------------------------------------------------------- PDF ---

fn pdf<R: Read + Seek>(mut r: R, size: u64) -> io::Result<Layout> {
    const NEEDLE: &[u8] = b"%%EOF";
    const WIN: u64 = 64 * 1024;
    const MAX_BACK: u64 = 256 * 1024 * 1024;

    let mut window_end = size;
    let mut scanned = 0u64;
    while window_end > 0 && scanned < MAX_BACK {
        let start = window_end.saturating_sub(WIN);
        let read_end = (window_end + NEEDLE.len() as u64 - 1).min(size);
        let mut buf = vec![0u8; (read_end - start) as usize];
        r.seek(SeekFrom::Start(start))?;
        r.read_exact(&mut buf)?;
        if let Some(i) = buf.windows(NEEDLE.len()).rposition(|w| w == NEEDLE) {
            return Ok(Layout {
                end: Some(start + i as u64 + NEEDLE.len() as u64),
                ..Default::default()
            });
        }
        scanned += window_end - start;
        window_end = start;
    }
    Ok(Layout::default())
}

// ------------------------------------------------------------------- ZIP ---

fn zip<R: Read + Seek>(mut r: R, size: u64) -> io::Result<Layout> {
    const EOCD: usize = 22;
    if size < EOCD as u64 {
        return Ok(Layout::default());
    }
    let tail = size.min(65_535 + EOCD as u64);
    let start = size - tail;
    let mut buf = vec![0u8; tail as usize];
    r.seek(SeekFrom::Start(start))?;
    r.read_exact(&mut buf)?;
    for i in (0..=buf.len() - EOCD).rev() {
        if &buf[i..i + 4] == b"PK\x05\x06" {
            let comment = u16::from_le_bytes([buf[i + 20], buf[i + 21]]) as u64;
            let end = start + i as u64 + EOCD as u64 + comment;
            if end <= size {
                return Ok(Layout { end: Some(end), ..Default::default() });
            }
        }
    }
    Ok(Layout::default())
}

// -------------------------------------------------------------- dispatch ---

pub fn layout<R: Read + Seek>(kind: Kind, r: R, size: u64) -> io::Result<Layout> {
    let res = match kind {
        Kind::Png => png(r, size),
        Kind::Jpeg => jpeg(r, size),
        Kind::Gif => gif(r, size),
        Kind::Pdf => pdf(r, size),
        Kind::Zip => zip(r, size),
        _ => return Ok(Layout::default()),
    };
    match res {
        // Running off the end of the file while walking = truncated/malformed.
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(Layout::default()),
        other => other,
    }
}

// -------------------------------------------------------------- reporting ---

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

fn hex_preview(b: &[u8]) -> String {
    b.iter().take(16).map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(" ")
}

fn kind_name(k: Kind) -> &'static str {
    match k {
        Kind::Png => "PNG",
        Kind::Jpeg => "JPEG",
        Kind::Gif => "GIF",
        Kind::Pdf => "PDF",
        Kind::Zip => "ZIP",
        _ => "file",
    }
}

/// Classify the trailing bytes. Returns (severity, what-it-looks-like).
pub fn classify_tail(kind: Kind, data: &[u8], total_len: u64) -> Option<(Severity, String)> {
    // Normal padding: a few newlines / NULs.
    if total_len <= 16 && data.iter().all(|b| b.is_ascii_whitespace() || *b == 0) {
        return None;
    }
    // Phones append a second JPEG (MPF/depth map) or an MP4 (motion photo).
    if kind == Kind::Jpeg {
        if data.starts_with(&[0xFF, 0xD8, 0xFF]) {
            return Some((
                Severity::Low,
                "another JPEG (common in phone photos: MPF / depth map / thumbnail)".into(),
            ));
        }
        if data.len() >= 8 && &data[4..8] == b"ftyp" {
            return Some((Severity::Low, "an MP4 video (common in motion photos)".into()));
        }
    }
    if let Some(k) = sniff(data) {
        let sev = if k.is_executable() { Severity::High } else { Severity::Medium };
        return Some((sev, k.label().to_string()));
    }
    let sev = if total_len > 16 { Severity::Medium } else { Severity::Low };
    Some((sev, "unrecognised data".into()))
}

fn read_at(file: &File, offset: u64, max: u64) -> io::Result<Vec<u8>> {
    let mut f = file;
    f.seek(SeekFrom::Start(offset))?;
    let mut buf = Vec::new();
    f.take(max).read_to_end(&mut buf)?;
    Ok(buf)
}

pub struct TrailingData;

impl Detector for TrailingData {
    fn name(&self) -> &'static str {
        "trailing-data"
    }

    fn run(&self, ctx: &ScanContext) -> anyhow::Result<Vec<Finding>> {
        let kind = match sniff(&ctx.header) {
            Some(k @ (Kind::Png | Kind::Jpeg | Kind::Gif | Kind::Pdf | Kind::Zip)) => k,
            _ => return Ok(vec![]),
        };
        let file = File::open(&ctx.path)?;
        let lay = layout(kind, &file, ctx.size)?;
        let mut out = Vec::new();
        let name = kind_name(kind);

        if !lay.odd_chunks.is_empty() {
            out.push(Finding {
                detector: self.name(),
                severity: Severity::Low,
                title: "Unusual PNG chunks".into(),
                detail: format!(
                    "Non-standard chunk name(s): {}. Private chunks can carry hidden data.",
                    lay.odd_chunks.join(", ")
                ),
            });
        }

        let Some(end) = lay.end else {
            out.push(Finding {
                detector: self.name(),
                severity: Severity::Low,
                title: format!("{name} end marker not found"),
                detail: format!(
                    "Could not find the proper end of this {name} structure. The file may be \
                     truncated (incomplete download), corrupted, or deliberately malformed."
                ),
            });
            return Ok(out);
        };

        if end >= ctx.size {
            return Ok(out);
        }
        let tail_len = ctx.size - end;
        let data = read_at(&file, end, TAIL_SAMPLE)?;
        let Some((severity, what)) = classify_tail(kind, &data, tail_len) else {
            return Ok(out);
        };

        let e = shannon(&data);
        let hint = if e >= 7.5 {
            " (looks encrypted or compressed)"
        } else if e < 5.5 {
            " (looks like text or structured data)"
        } else {
            ""
        };
        out.push(Finding {
            detector: self.name(),
            severity,
            title: format!("Data after the end of the {name} structure"),
            detail: format!(
                "{tail_len} bytes at offset {end}. Looks like: {what}. \
                 Entropy {e:.2} bits/byte{hint}. First bytes: {}. \
                 Extract: tail -c +{} {} > tail.bin",
                hex_preview(&data),
                end + 1,
                shell_quote(&ctx.path.to_string_lossy()),
            ),
        });
        Ok(out)
    }
}

// ------------------------------------------------------------------ tests ---

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn run(kind: Kind, bytes: &[u8]) -> Layout {
        layout(kind, Cursor::new(bytes.to_vec()), bytes.len() as u64).unwrap()
    }

    fn png_bytes() -> Vec<u8> {
        let mut v = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        let chunk = |v: &mut Vec<u8>, ty: &[u8; 4], data: &[u8]| {
            v.extend((data.len() as u32).to_be_bytes());
            v.extend(ty);
            v.extend(data);
            v.extend([0, 0, 0, 0]); // fake CRC (not checked)
        };
        chunk(&mut v, b"IHDR", &[0; 13]);
        chunk(&mut v, b"IDAT", &[1, 2, 3]);
        chunk(&mut v, b"IEND", &[]);
        v
    }

    #[test]
    fn png_clean() {
        let v = png_bytes();
        assert_eq!(run(Kind::Png, &v).end, Some(v.len() as u64));
    }

    #[test]
    fn png_with_tail_and_odd_chunk() {
        let mut v = png_bytes();
        let base = v.len() as u64;
        v.extend(b"PK\x03\x04hidden");
        assert_eq!(run(Kind::Png, &v).end, Some(base));

        // insert a private chunk before IEND
        let mut w = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        for (ty, data) in [(b"IHDR", &[0u8; 13][..]), (b"stEg", &[9u8; 4][..]), (b"IEND", &[][..])] {
            w.extend((data.len() as u32).to_be_bytes());
            w.extend(ty);
            w.extend(data);
            w.extend([0, 0, 0, 0]);
        }
        assert_eq!(run(Kind::Png, &w).odd_chunks, vec!["stEg".to_string()]);
    }

    #[test]
    fn png_vendor_chunks_are_not_odd() {
        let mut w = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        for (ty, data) in [
            (b"IHDR", &[0u8; 13][..]),
            (b"iDOT", &[1u8; 28][..]),
            (b"caBX", &[2u8; 10][..]),
            (b"IEND", &[][..]),
        ] {
            w.extend((data.len() as u32).to_be_bytes());
            w.extend(ty);
            w.extend(data);
            w.extend([0, 0, 0, 0]);
        }
        let l = run(Kind::Png, &w);
        assert!(l.odd_chunks.is_empty());
        assert_eq!(l.end, Some(w.len() as u64));
    }

    #[test]
    fn png_truncated_has_no_end() {
        let v = png_bytes();
        assert_eq!(run(Kind::Png, &v[..v.len() - 6]).end, None);
    }

    fn jpeg_bytes() -> Vec<u8> {
        let mut v = vec![0xFF, 0xD8];
        // APP1 with an embedded fake thumbnail EOI inside its payload
        v.extend([0xFF, 0xE1, 0x00, 0x06, 0xFF, 0xD9, 0x00, 0x00]);
        // SOS (len 4) + entropy data containing stuffed FF00 and RST0
        v.extend([0xFF, 0xDA, 0x00, 0x04, 0x00, 0x00]);
        v.extend([0x12, 0xFF, 0x00, 0x34, 0xFF, 0xD0, 0x56]);
        v.extend([0xFF, 0xD9]);
        v
    }

    #[test]
    fn jpeg_ignores_inner_ffd9_and_finds_real_eoi() {
        let mut v = jpeg_bytes();
        let end = v.len() as u64;
        assert_eq!(run(Kind::Jpeg, &v).end, Some(end));
        v.extend(b"SECRET");
        assert_eq!(run(Kind::Jpeg, &v).end, Some(end));
    }

    #[test]
    fn gif_end_found() {
        let mut v = b"GIF89a".to_vec();
        v.extend([1, 0, 1, 0, 0x00, 0, 0]); // LSD, no global color table
        v.extend([0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0x00]); // image descriptor
        v.push(0x02); // LZW min code size
        v.extend([0x02, 0xAA, 0xBB, 0x00]); // one sub-block + terminator
        v.push(0x3B);
        let end = v.len() as u64;
        v.extend(b"tail");
        assert_eq!(run(Kind::Gif, &v).end, Some(end));
    }

    #[test]
    fn pdf_uses_last_eof() {
        let mut v = b"%PDF-1.4\n1 0 obj<<>>endobj\n%%EOF\nupdate\n%%EOF\n".to_vec();
        let end = v.len() as u64 - 1; // right after the last "%%EOF"
        assert_eq!(run(Kind::Pdf, &v).end, Some(end));
        v.extend(b"HIDDEN DATA");
        assert_eq!(run(Kind::Pdf, &v).end, Some(end));
    }

    #[test]
    fn zip_eocd_with_comment_and_tail() {
        let mut v = b"PK\x05\x06".to_vec();
        v.extend([0u8; 16]);
        v.extend([3, 0]); // comment length = 3
        v.extend(b"abc");
        let end = v.len() as u64;
        v.extend(b"APPENDED");
        assert_eq!(run(Kind::Zip, &v).end, Some(end));
    }

    #[test]
    fn classify() {
        assert!(classify_tail(Kind::Png, b"\n", 1).is_none());
        let (s, _) = classify_tail(Kind::Png, &[0x7F, b'E', b'L', b'F'], 100).unwrap();
        assert_eq!(s, Severity::High);
        let (s, _) = classify_tail(Kind::Png, b"PK\x03\x04", 100).unwrap();
        assert_eq!(s, Severity::Medium);
        let (s, _) = classify_tail(Kind::Jpeg, &[0xFF, 0xD8, 0xFF, 0xE0], 5000).unwrap();
        assert_eq!(s, Severity::Low);
    }
}
