use crate::scanner::Report;

pub fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

pub fn print_text(r: &Report) {
    println!("{} ({})", r.path, human_size(r.size));
    if r.findings.is_empty() {
        // Deliberately not "safe": absence of findings is not a guarantee.
        println!("  no findings (this is not a guarantee of safety)");
        return;
    }
    for f in &r.findings {
        println!("  [{}] {}", f.severity, f.title);
        println!("         {}", f.detail);
    }
}
