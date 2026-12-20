pub mod archive;
pub mod entropy;
pub mod magic;
pub mod trailing;

use crate::detector::Detector;

/// Register new detectors here.
pub fn all() -> Vec<Box<dyn Detector>> {
    vec![
        Box::new(magic::MagicVsExtension),
        Box::new(trailing::TrailingData),
        Box::new(archive::ArchiveChecks),
        Box::new(entropy::RandomLookingText),
    ]
}
