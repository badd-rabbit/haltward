//! Scans by hand. The `haltward` command does the checking; this only counts and passes on what it says.

use crate::ask::Fault;
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};
use tauri::ipc::Channel;
use tauri::{AppHandle, Manager, State};
use tauri_plugin_dialog::DialogExt;

const TELL_EVERY: Duration = Duration::from_millis(80);
const MOST_FINDINGS: usize = 200;

#[derive(Default)]
pub struct Running(Mutex<Option<Child>>);

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Place {
    Downloads,
    File,
    Folder,
}

#[derive(Clone, Copy, Debug, Default, Serialize, PartialEq, Eq)]
pub struct Progress {
    checked: u64,
    total: u64,
}

#[derive(Debug, Default, Serialize, PartialEq, Eq)]
pub struct Outcome {
    checked: u64,
    skipped: u64,
    /// False when the scan was stopped or broke off, so it is never taken for a clean result.
    finished: bool,
    findings: Vec<Found>,
    /// There was nothing to check.
    #[serde(skip)]
    empty: bool,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
struct Found {
    path: String,
    verdict: String,
    summary: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Line {
    Count {
        files: u64,
    },
    Checked {
        path: String,
        verdict: String,
        findings: Vec<Reason>,
    },
    Skipped {
        #[allow(dead_code)]
        error: String,
    },
}

#[derive(Deserialize)]
struct Reason {
    summary: String,
}

#[tauri::command(async)]
pub fn scan(app: AppHandle, place: Place, progress: Channel<Progress>) -> Result<Option<Outcome>, Fault> {
    let Some(paths) = pick(&app, place) else { return Ok(None) };
    let command = crate::admin::command(true)
        .ok_or_else(|| Fault::failed("Haltward is not installed, so nothing can be scanned yet."))?;
    let mut child = Command::new(command)
        .args(["scan", "--json", "--count", "--"])
        .args(paths)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| Fault::failed(format!("The scan could not start: {error}.")))?;
    let output = child.stdout.take();
    let running = app.state::<Running>();
    // Only one at a time. A leftover one would report to a page that is no longer there.
    if let Some(mut old) = lock(&running).replace(child) {
        let _ = old.kill();
        let _ = old.wait();
    }
    let mut told = Instant::now();
    let mut outcome = output.map_or_else(Outcome::default, |output| {
        tally(BufReader::new(output), |now| {
            if told.elapsed() >= TELL_EVERY {
                told = Instant::now();
                let _ = progress.send(now);
            }
        })
    });
    // Nobody took it away, so it ended by itself. Code 2 means some files could not be checked.
    let ended = lock(&running).take().and_then(|mut child| child.wait().ok());
    let looked = outcome.checked + outcome.skipped > 0 || outcome.empty;
    outcome.finished = looked && ended.is_some_and(|status| matches!(status.code(), Some(0..=3)));
    Ok(Some(outcome))
}

fn tally(lines: impl BufRead, mut tell: impl FnMut(Progress)) -> Outcome {
    let (mut outcome, mut total) = (Outcome::default(), 0);
    for line in lines.lines().map_while(Result::ok) {
        match serde_json::from_str(&line) {
            Ok(Line::Count { files }) => (total, outcome.empty) = (files, files == 0),
            Ok(Line::Checked { path, verdict, findings }) => {
                outcome.checked += 1;
                if verdict != "clear" && outcome.findings.len() < MOST_FINDINGS {
                    let summary = findings.into_iter().next().map_or_else(String::new, |reason| reason.summary);
                    outcome.findings.push(Found { path, verdict, summary });
                }
            }
            Ok(Line::Skipped { .. }) | Err(_) => outcome.skipped += 1,
        }
        let checked = outcome.checked + outcome.skipped;
        tell(Progress { checked, total: total.max(checked) });
    }
    outcome
}

fn pick(app: &AppHandle, place: Place) -> Option<Vec<PathBuf>> {
    let dialog = || app.dialog().file();
    let picked = match place {
        Place::Downloads => return Some(vec![app.path().download_dir().ok()?]),
        Place::File => dialog().blocking_pick_files()?,
        Place::Folder => vec![dialog().blocking_pick_folder()?],
    };
    let paths: Vec<PathBuf> = picked.into_iter().filter_map(|path| path.into_path().ok()).collect();
    (!paths.is_empty()).then_some(paths)
}

#[tauri::command]
pub fn stop_scan(running: State<'_, Running>) {
    end(&running);
}

pub fn stop(app: &AppHandle) {
    end(&app.state::<Running>());
}

fn end(running: &Running) {
    if let Some(mut child) = lock(running).take() {
        let _ = child.kill();
        let _ = child.wait();
    }
}

fn lock(running: &Running) -> std::sync::MutexGuard<'_, Option<Child>> {
    running.0.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_everything_and_keeps_what_was_found() {
        let lines = r#"{"files":4}
{"path":"/a","verdict":"clear","findings":[]}
{"path":"/b","verdict":"dangerous","findings":[{"rule":"r","summary":"It is bad."}]}
{"path":"/c","error":"not downloaded"}
half a li"#;
        let mut last = Progress::default();
        let outcome = tally(lines.as_bytes(), |now| last = now);
        assert_eq!((outcome.checked, outcome.skipped, outcome.finished), (2, 2, false));
        assert_eq!(outcome.findings[0].summary, "It is bad.");
        assert_eq!(last, Progress { checked: 4, total: 4 });
    }
}
