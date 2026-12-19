use std::path::Path;

use serde::Serialize;

use crate::detector::{Detector, Finding, ScanContext, Severity};

#[derive(Debug, Serialize)]
pub struct Report {
    pub path: String,
    pub size: u64,
    pub findings: Vec<Finding>,
}

impl Report {
    pub fn max_severity(&self) -> Option<Severity> {
        self.findings.iter().map(|f| f.severity).max()
    }
}

pub fn scan(path: &Path, detectors: &[Box<dyn Detector>]) -> anyhow::Result<Report> {
    let ctx = ScanContext::open(path)?;
    let mut findings = Vec::new();

    for d in detectors {
        match d.run(&ctx) {
            Ok(mut f) => findings.append(&mut f),
            // A broken detector must never hide the others' results.
            Err(e) => findings.push(Finding {
                detector: d.name(),
                severity: Severity::Info,
                title: "Detector failed".into(),
                detail: e.to_string(),
            }),
        }
    }

    findings.sort_by(|a, b| b.severity.cmp(&a.severity));
    Ok(Report {
        path: path.display().to_string(),
        size: ctx.size,
        findings,
    })
}
