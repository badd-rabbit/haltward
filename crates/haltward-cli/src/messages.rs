//! Every sentence people read: what happened, what we did, what they can do.

use haltward_engine::{Report, Verdict, redact};
use serde_json::{Value, json};
use std::path::Path;

#[cfg(not(target_os = "macos"))]
pub const NOT_YET: &str = "Installing is not ready on this system yet. For now, use `haltward --try` to preview Haltward.\nNothing on this computer was changed.";

#[cfg(not(target_os = "macos"))]
pub const STATUS: &str = "Haltward is not protecting this computer yet.\nThe background guard is still being built. You can use `haltward scan`, `haltward check-command` and `haltward --try`.";

pub const PREVIEW_INTRO: &str = "Haltward preview\n\nIt only watches and reports. It will not stop, move or change anything, and it leaves nothing behind.\nIt does not check links, and very quick programs can be missed.";

const LONGEST: usize = 300;

/// Removes control characters, so a hostile file name cannot rewrite the screen.
pub fn safe(text: &str) -> String {
    let hidden = |c: &char| {
        c.is_control() || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    };
    let mut out: String = text.chars().take(LONGEST).map(|c| if hidden(&c) { '·' } else { c }).collect();
    if text.chars().nth(LONGEST).is_some() {
        out.push('…');
    }
    out
}

fn reasons(report: &Report) -> String {
    report.findings.iter().map(|f| format!("  {}", safe(&f.summary))).collect::<Vec<_>>().join("\n")
}

pub fn file(path: &Path, report: &Report) -> String {
    let headline = match report.verdict() {
        Verdict::Dangerous => "Dangerous file found.",
        _ => "This file may not be safe.",
    };
    format!(
        "{headline}\n{}\n  File: {}\n  Nothing was changed. Do not open it.",
        reasons(report),
        safe(&path.to_string_lossy())
    )
}

pub fn file_json(path: &Path, report: &Report) -> Value {
    json!({
        "path": path.to_string_lossy(),
        "verdict": format!("{:?}", report.verdict()).to_lowercase(),
        "findings": report.findings.iter().map(|f| json!({"rule": f.rule, "summary": f.summary})).collect::<Vec<_>>(),
    })
}

pub fn typed_command(report: &Report) -> String {
    match report.verdict() {
        Verdict::Clear => "Nothing suspicious found in this command.".into(),
        Verdict::Unsure => format!("Check this command before running it.\n{}", reasons(report)),
        Verdict::Dangerous => format!("Do not run this command.\n{}", reasons(report)),
    }
}

pub fn running_command(argv: &[String], report: &Report) -> String {
    let headline = match report.verdict() {
        Verdict::Dangerous => "A dangerous command is running.",
        _ => "A command worth checking is running.",
    };
    // Hide secrets before shortening, so a cut cannot split one in half.
    let shown = safe(&redact(&argv.join(" ")));
    format!("{headline}\n{}\n  Command: {shown}\n  This is a preview, so it was not stopped.", reasons(report))
}

pub fn scan_summary(checked: u64, skipped: u64, worst: Verdict) -> String {
    let files = |n: u64| if n == 1 { "1 file".to_string() } else { format!("{n} files") };
    let result = match worst {
        Verdict::Clear => "No known threats found.",
        Verdict::Unsure => "Some files need a closer look.",
        Verdict::Dangerous => "Dangerous files were found.",
    };
    let missed = if skipped > 0 { format!(" {} could not be checked.", files(skipped)) } else { String::new() };
    format!("Checked {}. {result}{missed}", files(checked))
}
