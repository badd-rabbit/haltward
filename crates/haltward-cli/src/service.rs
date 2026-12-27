//! Commands that talk to the background service, and the notifier that runs in each user's session.

use crate::messages::safe;
use haltward_ipc::{Client, ClientError, Event, GuardState, Outcome, Request, Response, SOCKET};
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub fn socket() -> PathBuf {
    // Lets tests talk to a test copy.
    std::env::var_os("HALTWARD_SOCKET").map_or_else(|| SOCKET.into(), PathBuf::from)
}

fn ask(request: &Request) -> Result<Response, String> {
    let answer = Client::connect(&socket()).and_then(|mut client| client.ask(request));
    match answer.map_err(|e| e.to_string())? {
        Response::Error(message) => Err(message),
        response => Ok(response),
    }
}

pub fn status() -> Result<u8, String> {
    let mut client = match Client::connect(&socket()) {
        Err(ClientError::NotRunning) => {
            println!("Haltward is not protecting this computer.\nInstall it with `haltward --install`.");
            return Ok(0);
        }
        other => other.map_err(|e| e.to_string())?,
    };
    let Response::Status(status) = client.ask(&Request::Status).map_err(|e| e.to_string())? else {
        return Err("The service gave an unexpected answer.".into());
    };
    let all_on = status.guards.iter().all(|g| matches!(g.state, GuardState::On | GuardState::Paused));
    println!("{}", if all_on { "Haltward is on." } else { "Haltward needs your attention." });
    for guard in &status.guards {
        let state = match guard.state {
            GuardState::On => "on",
            GuardState::Paused => "paused",
            GuardState::NeedsPermission => "needs permission",
            GuardState::Failed => "not working",
        };
        println!("  {}: {state}. {}", guard.name, safe(&guard.detail));
    }
    if status.guards.iter().any(|g| g.state == GuardState::NeedsPermission) {
        println!("\n{PERMISSION}");
    }
    Ok(if all_on { 0 } else { 2 })
}

pub const PERMISSION: &str = "To let Haltward check Downloads and Desktop:\n  1. Open System Settings > Privacy & Security > Full Disk Access.\n  2. Run this to show Haltward Guard in Finder. It is not in Applications:\n     open -R \"/Library/Application Support/Haltward/Haltward Guard.app\"\n  3. Drag Haltward Guard from Finder into the list, and turn it on.";

pub fn history() -> Result<u8, String> {
    if let Response::History(events) = ask(&Request::History { limit: 20 })? {
        if events.is_empty() {
            println!("Nothing has happened yet.");
        }
        for event in &events {
            println!("{}\n", describe(event));
        }
    }
    Ok(0)
}

pub fn quarantine() -> Result<u8, String> {
    if let Response::Quarantine(files) = ask(&Request::Quarantine)? {
        if files.is_empty() {
            println!("Quarantine is empty.");
        }
        for file in &files {
            println!(
                "{}\n  {}\n  {}. Number: {}\n",
                safe(&file.original.to_string_lossy()),
                safe(&file.summary),
                ago(file.time),
                file.id
            );
        }
        if !files.is_empty() {
            println!("To act on one: `haltward quarantine restore NUMBER` or `haltward quarantine delete NUMBER`.");
        }
    }
    Ok(0)
}

pub fn act(request: &Request) -> Result<u8, String> {
    if let Response::Done(message) = ask(request)? {
        println!("{}", safe(&message));
    }
    Ok(0)
}

/// Shows a notification for each event. launchd keeps this running while someone is signed in.
pub fn notify(print: bool) -> Result<u8, String> {
    loop {
        if let Ok(client) = Client::connect(&socket()) {
            let _ = client.watch(|event| {
                if print {
                    println!("{}", describe(&event));
                } else {
                    show(&event);
                }
            });
        }
        std::thread::sleep(Duration::from_secs(5));
    }
}

fn show(event: &Event) {
    // The words travel as arguments, never as script, so they cannot run anything.
    let script = ["on run argv", "display notification (item 2 of argv) with title (item 1 of argv)", "end run"];
    let mut command = Command::new("/usr/bin/osascript");
    for line in script {
        command.args(["-e", line]);
    }
    let _ = command.arg("--").arg(safe(&event.title)).arg(safe(&event.body)).status();
}

fn describe(event: &Event) -> String {
    let mark = match event.outcome {
        Outcome::Stopped | Outcome::Quarantined => "Handled",
        Outcome::Noticed => "For you to check",
        Outcome::Failed => "Needs your help",
    };
    format!(
        "{}\n  {}\n  {}\n  {mark}, {}",
        safe(&event.title),
        safe(&event.body),
        safe(&event.subject),
        ago(event.time)
    )
}

fn ago(time: u64) -> String {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let (count, unit) = match now.saturating_sub(time) {
        0..60 => return "just now".into(),
        s @ 60..3600 => (s / 60, "minute"),
        s @ 3600..86400 => (s / 3600, "hour"),
        s => (s / 86400, "day"),
    };
    format!("{count} {unit}{} ago", if count == 1 { "" } else { "s" })
}
