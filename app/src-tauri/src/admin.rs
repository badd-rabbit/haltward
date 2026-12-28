//! Choices that weaken protection. macOS asks for the administrator password, and the installed `haltward`
//! command, which only an administrator can change, does the work.

use crate::ask::{Fault, Kind, send};
use haltward_ipc::{Request, Response, Switch};
use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::process::Command;

const INSTALLED: &str = "/Library/Application Support/Haltward/Haltward.app/Contents/MacOS/haltward";

#[derive(Debug, Deserialize)]
#[serde(tag = "do", rename_all = "snake_case")]
pub enum Action {
    Install,
    Switch { guard: Switch, on: bool },
    Restore { id: String },
    AllowSite { site: String },
}

impl Action {
    fn arguments(&self) -> Vec<String> {
        let words = |list: &[&str]| list.iter().map(ToString::to_string).collect();
        match self {
            Self::Install => words(&["--install"]),
            Self::Switch { guard, on } => words(&["guard", name(*guard), if *on { "on" } else { "off" }]),
            // `--` keeps anything that follows from being read as an option.
            Self::Restore { id } => words(&["quarantine", "restore", "--", id]),
            Self::AllowSite { site } => words(&["links", "allow", "--", site]),
        }
    }

    /// The sentence above the password field.
    fn question(&self) -> String {
        match self {
            Self::Install => "Haltward wants to install its background guard.".into(),
            Self::Switch { guard, on } => {
                format!("Haltward wants to turn {} the {} guard.", if *on { "on" } else { "off" }, name(*guard))
            }
            Self::Restore { .. } => "Haltward wants to put a quarantined file back and trust it.".into(),
            Self::AllowSite { site } => format!("Haltward wants to stop blocking {site}."),
        }
    }

    fn request(self) -> Option<Request> {
        Some(match self {
            Self::Install => return None,
            Self::Switch { guard, on } => Request::Switch { guard, on },
            Self::Restore { id } => Request::Restore { id },
            Self::AllowSite { site } => Request::AllowSite { site },
        })
    }
}

fn name(guard: Switch) -> &'static str {
    match guard {
        Switch::Commands => "commands",
        Switch::Files => "files",
        Switch::Links => "links",
    }
}

/// The installed command. Before the first install, the one that was built next to this window.
pub fn command(may_be_built: bool) -> Option<PathBuf> {
    let installed = PathBuf::from(INSTALLED);
    if installed.is_file() && crate::test_socket().is_none() {
        return Some(installed);
    }
    let here = std::env::current_exe().ok()?;
    // target/release/haltward-window, or target/release/bundle/macos/Haltward.app/Contents/MacOS/haltward-window
    let built = here.ancestors().skip(1).take(6).map(|folder| folder.join("haltward")).find(|file| file.is_file());
    built.filter(|_| may_be_built)
}

#[tauri::command(async)]
pub fn admin(action: Action) -> Result<String, Fault> {
    if crate::test_socket().is_some() {
        let request = action.request().ok_or_else(|| Fault::failed("A test guard cannot be installed."))?;
        return match send(&request)? {
            Response::Done(message) => Ok(message),
            _ => Err(Fault::failed("The guard gave an unexpected answer.")),
        };
    }
    let first = matches!(action, Action::Install);
    let Some(command) = command(first) else {
        return Err(Fault::failed(if first {
            "The installer is not next to this app. Follow the steps in the README to install Haltward."
        } else {
            "Haltward is not installed."
        }));
    };
    with_password(&command, &action)
}

/// Every word travels as an argument and is quoted by AppleScript itself, so none can become a command.
const SCRIPT: [&str; 7] = [
    "on run argv",
    "set line_ to \"\"",
    "repeat with i from 2 to count of argv",
    "set line_ to line_ & quoted form of (item i of argv) & \" \"",
    "end repeat",
    "do shell script line_ with prompt (item 1 of argv) with administrator privileges",
    "end run",
];

fn with_password(command: &Path, action: &Action) -> Result<String, Fault> {
    let mut script = Command::new("/usr/bin/osascript");
    for line in SCRIPT {
        script.args(["-e", line]);
    }
    let output = script
        .arg("--")
        .arg(action.question())
        .arg(command)
        .args(action.arguments())
        .output()
        .map_err(|error| Fault::failed(error.to_string()))?;
    let said = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if output.status.success() { Ok(said) } else { Err(why(&String::from_utf8_lossy(&output.stderr))) }
}

/// osascript says "123:456: execution error: MESSAGE (NUMBER)".
fn why(error: &str) -> Fault {
    let text = error.trim();
    if text.ends_with("(-128)") {
        return Fault { kind: Kind::Cancelled, message: "Nothing was changed.".into() };
    }
    let text = text.split_once("execution error: ").map_or(text, |(_, rest)| rest);
    let text = text.rsplit_once(" (").filter(|(_, end)| end.ends_with(')')).map_or(text, |(start, _)| start);
    Fault::failed(if text.is_empty() { "That did not work." } else { text })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_never_become_commands() {
        let nasty = r#"x'; touch /tmp/owned; echo "$(id)` \ é"#;
        let action = Action::AllowSite { site: nasty.into() };
        assert_eq!(action.arguments(), ["links", "allow", "--", nasty]);
        // The same script without the password step.
        let mut script = Command::new("/usr/bin/osascript");
        for line in SCRIPT {
            script.args(["-e", &line.replace(" with prompt (item 1 of argv) with administrator privileges", "")]);
        }
        let output = script.args(["--", "question", "/bin/echo"]).args(action.arguments()).output().unwrap();
        let said = String::from_utf8_lossy(&output.stdout);
        assert_eq!(said.trim_end(), format!("links allow -- {nasty}"), "{}", String::from_utf8_lossy(&output.stderr));
    }

    #[test]
    fn errors_are_readable() {
        assert_eq!(why("0:97: execution error: User canceled. (-128)\n").kind, Kind::Cancelled);
        let fault = why("0:97: execution error: The file was not restored because another file is there. (2)\n");
        assert_eq!(fault, Fault::failed("The file was not restored because another file is there."));
        assert_eq!(why("").message, "That did not work.");
    }
}
