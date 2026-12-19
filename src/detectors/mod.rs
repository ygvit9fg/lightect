pub mod magic;

use crate::detector::Detector;

/// Register new detectors here.
pub fn all() -> Vec<Box<dyn Detector>> {
    vec![Box::new(magic::MagicVsExtension)]
}
