//! Shannon entropy helper + a detector for "text" files that look random.
//!
//! Entropy alone says little about compressed formats (zip, jpg, png are
//! always high-entropy), so it is only used where it has a clear meaning:
//! a file named .txt/.csv/.json/... whose contents look encrypted or packed.

use crate::detector::{Detector, Finding, ScanContext, Severity};
use crate::detectors::magic::{is_text_like, sniff};

/// Shannon entropy in bits per byte (0.0 ..= 8.0).
pub fn shannon(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let n = data.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

const MIN_SAMPLE: usize = 4096;
const THRESHOLD: f64 = 7.2;

pub struct RandomLookingText;

impl Detector for RandomLookingText {
    fn name(&self) -> &'static str {
        "random-looking-text"
    }

    fn run(&self, ctx: &ScanContext) -> anyhow::Result<Vec<Finding>> {
        // A known signature is already handled by the magic detector.
        if !is_text_like(ctx.extension.as_deref())
            || ctx.header.len() < MIN_SAMPLE
            || sniff(&ctx.header).is_some()
        {
            return Ok(vec![]);
        }
        let e = shannon(&ctx.header);
        if e < THRESHOLD {
            return Ok(vec![]);
        }
        Ok(vec![Finding {
            detector: self.name(),
            severity: Severity::Medium,
            title: "Text-like file with random-looking contents".into(),
            detail: format!(
                "Entropy of the first {} bytes is {e:.2} bits/byte (plain text is usually 4-5.5). \
                 The data may be encrypted, compressed or encoded binary.",
                ctx.header.len()
            ),
        }])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zeros_have_zero_entropy() {
        assert_eq!(shannon(&[0u8; 1000]), 0.0);
    }

    #[test]
    fn uniform_bytes_have_max_entropy() {
        let data: Vec<u8> = (0..=255u8).cycle().take(256 * 16).collect();
        assert!((shannon(&data) - 8.0).abs() < 1e-9);
    }

    #[test]
    fn english_text_is_low() {
        let t = b"the quick brown fox jumps over the lazy dog ".repeat(200);
        assert!(shannon(&t) < 5.0);
    }
}
