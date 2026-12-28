//! Messages between the background service and everything people use.
//! One JSON object per line over a local socket. The service learns who is asking from the socket itself.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub const SOCKET: &str = "/var/run/haltward.sock";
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
}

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

#[cfg(unix)]
pub use client::Client;

#[cfg(unix)]
mod client {
    use super::{ClientError, Event, Request, Response};
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::time::Duration;

    pub struct Client {
        reader: BufReader<UnixStream>,
    }

    impl Client {
        pub fn connect(socket: &Path) -> Result<Self, ClientError> {
            let stream = UnixStream::connect(socket).map_err(|_| ClientError::NotRunning)?;
            Ok(Self { reader: BufReader::new(stream) })
        }

        pub fn ask(&mut self, request: &Request) -> Result<Response, ClientError> {
            // Downloading the list may take the service five minutes.
            let patience = if *request == Request::UpdateThreats { 330 } else { 10 };
            self.reader.get_ref().set_read_timeout(Some(Duration::from_secs(patience))).map_err(bad)?;
            self.send(request)?;
            self.next()
        }

        /// Calls `on_event` for each event until the service goes away.
        pub fn watch(mut self, mut on_event: impl FnMut(Event)) -> Result<(), ClientError> {
            self.send(&Request::Watch)?;
            loop {
                match self.next()? {
                    Response::Event(event) => on_event(event),
                    Response::Error(message) => return Err(ClientError::BadAnswer(message)),
                    _ => {}
                }
            }
        }

        fn send(&mut self, request: &Request) -> Result<(), ClientError> {
            let mut line = serde_json::to_vec(request).map_err(bad)?;
            line.push(b'\n');
            self.reader.get_mut().write_all(&line).map_err(bad)
        }

        fn next(&mut self) -> Result<Response, ClientError> {
            let mut line = String::new();
            loop {
                line.clear();
                if self.reader.read_line(&mut line).map_err(bad)? == 0 {
                    return Err(ClientError::NotRunning);
                }
                // Blank lines only show that the service is alive.
                if !line.trim().is_empty() {
                    return serde_json::from_str(&line).map_err(bad);
                }
            }
        }
    }

    fn bad(error: impl std::fmt::Display) -> ClientError {
        ClientError::BadAnswer(error.to_string())
    }
}
