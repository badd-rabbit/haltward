//! The shell add-on. It changes only this person's own profile, so no password is needed.

use crate::ask::Fault;
use std::process::Command;

/// `None` when it cannot be told, for example with an older Haltward.
#[tauri::command(async)]
pub fn terminal() -> Option<bool> {
    let output = run("status").ok()?;
    match output.status.code() {
        Some(0) => Some(true),
        Some(1) => Some(false),
        _ => None,
    }
}

#[tauri::command(async)]
pub fn set_terminal(on: bool) -> Result<String, Fault> {
    let output = run(if on { "on" } else { "off" })?;
    if output.status.success() {
        return Ok(if on {
            "New terminal windows check commands before they run.".into()
        } else {
            "New terminal windows no longer check commands before they run.".into()
        });
    }
    let more = "Run `haltward shell on` in your terminal to see how to add it yourself.";
    let why = String::from_utf8_lossy(&output.stderr);
    Err(Fault::failed(if on { format!("{} {more}", why.trim()) } else { why.trim().into() }))
}

fn run(state: &str) -> Result<std::process::Output, Fault> {
    // A test guard must not change the real profile.
    let command = crate::admin::command(false).filter(|_| crate::test_socket().is_none());
    let command = command.ok_or_else(|| Fault::failed("Haltward is not installed."))?;
    let words: &[&str] = if state == "status" { &["shell"] } else { &["shell", state] };
    Command::new(command).args(words).output().map_err(|error| Fault::failed(error.to_string()))
}
