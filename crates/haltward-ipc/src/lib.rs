//! Messages between the background service and everything people use.
//! One JSON object per line over a local socket. The service learns who is asking from the socket itself.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[cfg(target_os = "macos")]
pub const SOCKET: &str = "/var/run/haltward.sock";
/// In a folder that only the guard can write to and that the system removes with it.
#[cfg(target_os = "linux")]
pub const SOCKET: &str = "/run/haltward/socket";
/// Only an administrator can create anything under this name, so no other program can pretend to be the guard.
#[cfg(windows)]
pub const SOCKET: &str = r"\\.\pipe\ProtectedPrefix\Administrators\Haltward";
pub const MAX_MESSAGE: usize = 64 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "ask", rename_all = "snake_case")]
pub enum Request {
    Status,
    History {
        limit: usize,
    },
    Quarantine,
    Restore {
        id: String,
    },
    Delete {
        id: String,
    },
    /// Turn a guard on or off.
    Switch {
        guard: Switch,
        on: bool,
    },
    /// Never block this website.
    AllowSite {
        site: String,
    },
    /// The shell add-on stopped this command before it ran. The service judges it again itself.
    Typed {
        command: String,
    },
    /// Look for a newer threat list now. Can take minutes.
    UpdateThreats,
    /// Look for a newer Haltward now, and install it.
    Update,
    /// Continue as the helper in this account, which hands over files from private folders.
    Helper,
    /// Keep the connection open and send each new event.
    Watch,
}

/// The guards people can turn off.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Switch {
    Commands,
    Files,
    Links,
    /// Installing new versions of Haltward by itself.
    Updates,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "answer", content = "value", rename_all = "snake_case")]
pub enum Response {
    Status(Status),
    History(Vec<Event>),
    Quarantine(Vec<Held>),
    Done(String),
    Event(Event),
    Error(String),
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Status {
    pub version: String,
    pub since: u64,
    pub guards: Vec<Guard>,
    #[serde(default)]
    pub found: Found,
}

/// How often something turned up on this computer, as far back as the history goes. Only what the person who asks
/// may see.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Found {
    /// Dangerous commands that were stopped.
    pub commands: u64,
    /// Dangerous websites that were blocked.
    pub websites: u64,
    /// Dangerous files that were locked away.
    pub files: u64,
    /// What Haltward was not sure about, or could not deal with.
    pub to_check: u64,
}

impl Found {
    pub fn add(&mut self, event: &Event) {
        let count = match event.outcome {
            Outcome::Stopped if event.rules.iter().any(|rule| rule == BAD_WEBSITE) => &mut self.websites,
            Outcome::Stopped => &mut self.commands,
            Outcome::Quarantined => &mut self.files,
            Outcome::Noticed | Outcome::Failed => &mut self.to_check,
        };
        *count += 1;
    }
}

/// The rule given for a blocked website.
pub const BAD_WEBSITE: &str = "bad-website";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Guard {
    pub name: String,
    pub state: GuardState,
    pub detail: String,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GuardState {
    On,
    /// Someone turned it off.
    Off,
    NeedsPermission,
    /// Standing aside for a good reason, given in the detail.
    Paused,
    Failed,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Stopped,
    Quarantined,
    /// Uncertain, so only reported.
    Noticed,
    /// Dangerous, but Haltward could not deal with it.
    Failed,
}

/// Something that happened, already worded for people and with secrets removed.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Event {
    /// Seconds since 1970.
    pub time: u64,
    pub outcome: Outcome,
    pub title: String,
    pub body: String,
    /// The command or file concerned.
    pub subject: String,
    pub rules: Vec<String>,
    /// Who may see this.
    pub user: u32,
}

/// A file in quarantine.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Held {
    pub id: String,
    pub time: u64,
    pub original: PathBuf,
    pub fingerprint: String,
    pub summary: String,
    pub user: u32,
    pub group: u32,
    pub mode: u32,
    /// Came from the helper in someone's account, which also has to put it back.
    #[serde(default)]
    pub helper: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("the Haltward service is not running")]
    NotRunning,
    #[error("the Haltward service did not answer properly: {0}")]
    BadAnswer(String),
}

/// Where a test copy of the service listens, which keeps everything in `data`.
#[cfg(unix)]
pub fn socket_for(data: &std::path::Path) -> PathBuf {
    data.join("socket")
}

/// Windows keeps these names in one place for the whole computer, not in folders.
#[cfg(windows)]
pub fn socket_for(data: &std::path::Path) -> PathBuf {
    let plain = |c: char| if c.is_ascii_alphanumeric() { c } else { '-' };
    format!(r"\\.\pipe\haltward-{}", data.to_string_lossy().chars().map(plain).collect::<String>()).into()
}

/// The entrance for administrators beside the one for everyone. Windows checks who may open it.
#[cfg(windows)]
pub fn for_administrators(socket: &std::path::Path) -> PathBuf {
    let mut name = socket.as_os_str().to_owned();
    name.push(".administrators");
    name.into()
}

/// What an ordinary caller may do: read and write, but not open another entrance under the same name.
#[cfg(windows)]
pub const CALLER_RIGHTS: u32 = 0x0012_019B;

#[cfg(any(unix, windows))]
pub use client::Client;

#[cfg(any(unix, windows))]
mod client;
