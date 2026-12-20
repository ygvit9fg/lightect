//! Detector 1: file extension vs. real type (magic bytes).
//! Classic trick: an executable or archive wearing a harmless extension.

use crate::detector::{Detector, Finding, ScanContext, Severity};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Png,
    Jpeg,
    Gif,
    Pdf,
    Zip,
    Gzip,
    SevenZip,
    Rar,
    Pcap,
    Sqlite,
    Elf,
    MachO,
    Pe,
    Script,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Png => "PNG image",
            Kind::Jpeg => "JPEG image",
            Kind::Gif => "GIF image",
            Kind::Pdf => "PDF document",
            Kind::Zip => "ZIP container (zip/docx/xlsx/jar/apk...)",
            Kind::Gzip => "gzip archive",
            Kind::SevenZip => "7-Zip archive",
            Kind::Rar => "RAR archive",
            Kind::Pcap => "packet capture (pcap/pcapng)",
            Kind::Sqlite => "SQLite database",
            Kind::Elf => "ELF executable",
            Kind::MachO => "Mach-O executable",
            Kind::Pe => "Windows PE executable",
            Kind::Script => "script with a shebang (#!)",
        }
    }

    /// Native executables and shebang scripts.
    pub fn is_executable(self) -> bool {
        matches!(self, Kind::Elf | Kind::MachO | Kind::Pe | Kind::Script)
    }

    fn is_native_binary(self) -> bool {
        matches!(self, Kind::Elf | Kind::MachO | Kind::Pe)
    }
}

/// Identify a file type from its first bytes.
pub fn sniff(h: &[u8]) -> Option<Kind> {
    const PNG: &[u8] = &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    if h.starts_with(PNG) {
        return Some(Kind::Png);
    }
    if h.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some(Kind::Jpeg);
    }
    if h.starts_with(b"GIF87a") || h.starts_with(b"GIF89a") {
        return Some(Kind::Gif);
    }
    if h.starts_with(b"%PDF-") {
        return Some(Kind::Pdf);
    }
    if h.starts_with(b"PK\x03\x04") || h.starts_with(b"PK\x05\x06") {
        return Some(Kind::Zip);
    }
    if h.starts_with(&[0x1F, 0x8B]) {
        return Some(Kind::Gzip);
    }
    if h.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
        return Some(Kind::SevenZip);
    }
    if h.starts_with(b"Rar!\x1A\x07") {
        return Some(Kind::Rar);
    }
    if h.starts_with(b"SQLite format 3\0") {
        return Some(Kind::Sqlite);
    }
    if h.starts_with(&[0x7F, b'E', b'L', b'F']) {
        return Some(Kind::Elf);
    }
    // Mach-O thin (both endians)
    if h.starts_with(&[0xFE, 0xED, 0xFA, 0xCE])
        || h.starts_with(&[0xFE, 0xED, 0xFA, 0xCF])
        || h.starts_with(&[0xCE, 0xFA, 0xED, 0xFE])
        || h.starts_with(&[0xCF, 0xFA, 0xED, 0xFE])
    {
        return Some(Kind::MachO);
    }
    // Mach-O fat shares 0xCAFEBABE with Java classes; a small arch count tells them apart.
    if h.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE]) && h.len() >= 8 {
        let n = u32::from_be_bytes([h[4], h[5], h[6], h[7]]);
        if (1..=30).contains(&n) {
            return Some(Kind::MachO);
        }
    }
    if h.starts_with(b"MZ") {
        return Some(Kind::Pe);
    }
    if h.starts_with(&[0xA1, 0xB2, 0xC3, 0xD4])
        || h.starts_with(&[0xD4, 0xC3, 0xB2, 0xA1])
        || h.starts_with(&[0xA1, 0xB2, 0x3C, 0x4D])
        || h.starts_with(&[0x4D, 0x3C, 0xB2, 0xA1])
        || h.starts_with(&[0x0A, 0x0D, 0x0D, 0x0A])
    {
        return Some(Kind::Pcap);
    }
    if h.starts_with(b"#!") {
        return Some(Kind::Script);
    }
    None
}

enum Expect {
    /// Extension promises exactly this kind.
    Kind(Kind),
    /// Plain-text-ish extension: anything binary hiding here is odd.
    Text,
    Unknown,
}

fn expected_for(ext: Option<&str>) -> Expect {
    match ext {
        Some("png") => Expect::Kind(Kind::Png),
        Some("jpg" | "jpeg") => Expect::Kind(Kind::Jpeg),
        Some("gif") => Expect::Kind(Kind::Gif),
        Some("pdf") => Expect::Kind(Kind::Pdf),
        Some(
            "zip" | "docx" | "xlsx" | "pptx" | "odt" | "ods" | "odp" | "epub" | "jar" | "apk"
            | "ipa",
        ) => Expect::Kind(Kind::Zip),
        Some("gz" | "tgz") => Expect::Kind(Kind::Gzip),
        Some("7z") => Expect::Kind(Kind::SevenZip),
        Some("rar") => Expect::Kind(Kind::Rar),
        Some("pcap" | "pcapng" | "cap") => Expect::Kind(Kind::Pcap),
        Some("sqlite" | "sqlite3" | "db") => Expect::Kind(Kind::Sqlite),
        Some(
            "txt" | "md" | "csv" | "json" | "log" | "xml" | "yaml" | "yml" | "ini" | "conf"
            | "py" | "sh" | "c" | "h" | "rs" | "js" | "rb" | "pl",
        ) => Expect::Text,
        _ => Expect::Unknown,
    }
}

/// True for extensions that should contain plain text / source code.
pub fn is_text_like(ext: Option<&str>) -> bool {
    matches!(expected_for(ext), Expect::Text)
}

/// Pure logic, easy to unit-test: (severity, title, detail).
pub fn analyze(ext: Option<&str>, header: &[u8]) -> Vec<(Severity, String, String)> {
    let actual = sniff(header);
    let ext_disp = ext.map(|e| format!(".{e}")).unwrap_or_else(|| "(none)".into());
    let mut out = Vec::new();

    match (expected_for(ext), actual) {
        (Expect::Kind(e), Some(a)) if e == a => {}
        (Expect::Kind(e), Some(a)) => {
            let sev = if a.is_executable() { Severity::High } else { Severity::Medium };
            out.push((
                sev,
                "Extension does not match file contents".into(),
                format!(
                    "Extension {ext_disp} suggests {}, but the contents look like {}.",
                    e.label(),
                    a.label()
                ),
            ));
        }
        (Expect::Kind(e), None) => out.push((
            Severity::Medium,
            "Contents do not match the extension".into(),
            format!(
                "Extension {ext_disp} suggests {}, but no matching signature was found at the start of the file.",
                e.label()
            ),
        )),
        (Expect::Text, Some(a)) if a.is_native_binary() => out.push((
            Severity::High,
            "Executable disguised as a text/data file".into(),
            format!("Extension {ext_disp} looks harmless, but the contents are a {}.", a.label()),
        )),
        (Expect::Text, Some(Kind::Script)) => {}
        (Expect::Text, Some(a)) => out.push((
            Severity::Medium,
            "Binary data in a text-like file".into(),
            format!("Extension {ext_disp} suggests text, but the contents look like {}.", a.label()),
        )),
        (Expect::Unknown, Some(a)) if a.is_native_binary() => out.push((
            Severity::Low,
            "Native executable".into(),
            format!("Detected {}. Extension: {ext_disp}. Do not run it unless you trust the source.", a.label()),
        )),
        _ => {}
    }
    out
}

pub struct MagicVsExtension;

impl Detector for MagicVsExtension {
    fn name(&self) -> &'static str {
        "magic-vs-extension"
    }

    fn run(&self, ctx: &ScanContext) -> anyhow::Result<Vec<Finding>> {
        if ctx.header.is_empty() {
            return Ok(vec![]);
        }
        Ok(analyze(ctx.extension.as_deref(), &ctx.header)
            .into_iter()
            .map(|(severity, title, detail)| Finding {
                detector: self.name(),
                severity,
                title,
                detail,
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PNG: &[u8] = &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0];

    #[test]
    fn matching_png_is_clean() {
        assert!(analyze(Some("png"), PNG).is_empty());
    }

    #[test]
    fn macho_named_pdf_is_high() {
        let r = analyze(Some("pdf"), &[0xCF, 0xFA, 0xED, 0xFE, 0, 0, 0, 0]);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].0, Severity::High);
    }

    #[test]
    fn zip_named_png_is_medium() {
        let r = analyze(Some("png"), b"PK\x03\x04rest");
        assert_eq!(r[0].0, Severity::Medium);
    }

    #[test]
    fn docx_is_zip_and_fine() {
        assert!(analyze(Some("docx"), b"PK\x03\x04rest").is_empty());
    }

    #[test]
    fn elf_named_txt_is_high() {
        let r = analyze(Some("txt"), &[0x7F, b'E', b'L', b'F', 2, 1, 1, 0]);
        assert_eq!(r[0].0, Severity::High);
    }

    #[test]
    fn java_class_is_not_macho() {
        // 0xCAFEBABE + version 0x00000034 (Java 8)
        let h = [0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 0x34];
        assert_eq!(sniff(&h), None);
    }

    #[test]
    fn plain_text_is_clean() {
        assert!(analyze(Some("txt"), b"hello world\n").is_empty());
    }
}
