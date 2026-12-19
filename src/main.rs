mod detector;
mod detectors;
mod output;
mod scanner;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use detector::Severity;

#[derive(Parser)]
#[command(
    name = "lightect",
    version,
    about = "Light static triage for downloaded files. Never executes or opens what it scans."
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Scan one or more files and report suspicious signs
    Scan {
        /// Files to scan
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Scan { paths, json } => run_scan(paths, json),
    }
}

/// Exit codes: 0 = nothing notable, 1 = at least one MEDIUM+ finding, 2 = a file could not be scanned.
fn run_scan(paths: Vec<PathBuf>, json: bool) -> ExitCode {
    let detectors = detectors::all();
    let mut reports = Vec::new();
    let mut had_error = false;

    for p in &paths {
        match scanner::scan(p, &detectors) {
            Ok(r) => reports.push(r),
            Err(e) => {
                eprintln!("lightect: {}: {e}", p.display());
                had_error = true;
            }
        }
    }

    if json {
        println!("{}", serde_json::to_string_pretty(&reports).unwrap());
    } else {
        for r in &reports {
            output::print_text(r);
        }
    }

    if had_error {
        return ExitCode::from(2);
    }
    let worst = reports.iter().filter_map(|r| r.max_severity()).max();
    match worst {
        Some(s) if s >= Severity::Medium => ExitCode::from(1),
        _ => ExitCode::SUCCESS,
    }
}
