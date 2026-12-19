//! Core types: findings, scan context and the `Detector` trait.

use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::Serialize;

/// How many bytes from the start of the file every detector gets for free.
/// Detectors that need more (tail, TOC, entropy blocks) read it themselves.
pub const HEADER_LEN: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Severity::Info => "INFO",
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
        };
        f.write_str(s)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub detector: &'static str,
    pub severity: Severity,
    pub title: String,
    pub detail: String,
}

/// Everything a detector may look at. The file is never loaded fully:
/// only a bounded header is read up front.
pub struct ScanContext {
    pub path: PathBuf,
    pub size: u64,
    /// Lowercased extension without the dot.
    pub extension: Option<String>,
    pub header: Vec<u8>,
}

impl ScanContext {
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        let meta = std::fs::metadata(path)?;
        if !meta.is_file() {
            anyhow::bail!("not a regular file");
        }
        let mut header = Vec::with_capacity(HEADER_LEN.min(meta.len() as usize));
        File::open(path)?
            .take(HEADER_LEN as u64)
            .read_to_end(&mut header)?;
        let extension = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase());
        Ok(Self {
            path: path.to_path_buf(),
            size: meta.len(),
            extension,
            header,
        })
    }
}

/// One detector = one kind of suspicion. Keep them small and explainable:
/// every finding must tell the user *why* it was raised.
pub trait Detector {
    fn name(&self) -> &'static str;
    fn run(&self, ctx: &ScanContext) -> anyhow::Result<Vec<Finding>>;
}
