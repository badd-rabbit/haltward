//! Plain questions to the guard, and news from it.

use haltward_ipc::{Client, ClientError, Request, Response, SOCKET};
use serde::Serialize;
use std::path::PathBuf;
use std::time::Duration;
use tauri::{AppHandle, Emitter};

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// The guard is not running.
    Absent,
    /// The person closed the password question.
    Cancelled,
    Failed,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Fault {
    pub kind: Kind,
    pub message: String,
}

impl Fault {
    pub fn failed(message: impl Into<String>) -> Self {
        Self { kind: Kind::Failed, message: message.into() }
    }
}

fn socket() -> PathBuf {
    crate::test_socket().unwrap_or_else(|| SOCKET.into())
}

pub fn send(request: &Request) -> Result<Response, Fault> {
    match Client::connect(&socket()).and_then(|mut client| client.ask(request)) {
        Ok(Response::Error(message)) => Err(Fault::failed(message)),
        Ok(answer) => Ok(answer),
        Err(ClientError::NotRunning) => Err(Fault { kind: Kind::Absent, message: "Haltward is not running.".into() }),
        Err(error) => Err(Fault::failed(format!("{error}."))),
    }
}

/// What the page may ask without a password. The guard checks again who is asking.
fn is_plain(request: &Request) -> bool {
    matches!(
        request,
        Request::Status
            | Request::History { .. }
            | Request::Quarantine
            | Request::Delete { .. }
            | Request::UpdateThreats
            | Request::Update
    )
}

#[tauri::command(async)]
pub fn ask(request: Request) -> Result<Response, Fault> {
    if !is_plain(&request) {
        return Err(Fault::failed("That needs an administrator password."));
    }
    send(&request)
}

/// Tells the page when something happened, and keeps the menu bar honest.
pub fn watch(app: AppHandle) {
    let news = app.clone();
    std::thread::spawn(move || {
        loop {
            if let Ok(client) = Client::connect(&socket()) {
                let _ = client.watch(|_| drop(news.emit("happening", ())));
            }
            std::thread::sleep(Duration::from_secs(3));
        }
    });
    std::thread::spawn(move || {
        loop {
            crate::tray::show(&app, send(&Request::Status).ok().as_ref());
            std::thread::sleep(Duration::from_secs(5));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_page_cannot_weaken_protection_without_a_password() {
        for line in [
            r#"{"ask":"restore","id":"1"}"#,
            r#"{"ask":"switch","guard":"links","on":false}"#,
            r#"{"ask":"allow_site","site":"x.test"}"#,
            r#"{"ask":"helper"}"#,
            r#"{"ask":"watch"}"#,
        ] {
            let request: Request = serde_json::from_str(line).unwrap();
            assert_eq!(ask(request).unwrap_err().kind, Kind::Failed, "{line}");
        }
        assert!(is_plain(&serde_json::from_str(r#"{"ask":"history","limit":200}"#).unwrap()));
    }
}
