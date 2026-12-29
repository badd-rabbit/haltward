use crate::{ClientError, Event, Request, Response};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::time::Duration;

#[cfg(unix)]
type Stream = std::os::unix::net::UnixStream;
#[cfg(windows)]
type Stream = std::fs::File;

pub struct Client {
    /// Missing after the service took too long.
    reader: Option<BufReader<Stream>>,
}

impl Client {
    pub fn connect(socket: &Path) -> Result<Self, ClientError> {
        let stream = open(socket).map_err(|_| ClientError::NotRunning)?;
        Ok(Self { reader: Some(BufReader::new(stream)) })
    }

    #[cfg(unix)]
    pub fn ask(&mut self, request: &Request) -> Result<Response, ClientError> {
        let reader = self.reader.as_mut().ok_or(ClientError::NotRunning)?;
        reader.get_ref().set_read_timeout(Some(patience(request))).map_err(bad)?;
        send(reader, request)?;
        next(reader)
    }

    /// Reading from the service on Windows cannot end by itself, so someone else waits for it.
    #[cfg(windows)]
    pub fn ask(&mut self, request: &Request) -> Result<Response, ClientError> {
        let mut reader = self.reader.take().ok_or(ClientError::NotRunning)?;
        let (sender, answer) = std::sync::mpsc::channel();
        let question = request.clone();
        std::thread::spawn(move || {
            let result = send(&mut reader, &question).and_then(|()| next(&mut reader));
            let _ = sender.send((result, reader));
        });
        let (result, reader) = answer.recv_timeout(patience(request)).map_err(|_| bad("it took too long"))?;
        self.reader = Some(reader);
        result
    }

    /// Calls `on_event` for each event until the service goes away.
    pub fn watch(self, mut on_event: impl FnMut(Event)) -> Result<(), ClientError> {
        let mut reader = self.reader.ok_or(ClientError::NotRunning)?;
        send(&mut reader, &Request::Watch)?;
        loop {
            match next(&mut reader)? {
                Response::Event(event) => on_event(event),
                Response::Error(message) => return Err(ClientError::BadAnswer(message)),
                _ => {}
            }
        }
    }
}

#[cfg(unix)]
fn open(socket: &Path) -> std::io::Result<Stream> {
    Stream::connect(socket)
}

/// Tries the entrance for administrators first. Everyone else is turned away there and uses the other one.
#[cfg(windows)]
fn open(socket: &Path) -> std::io::Result<Stream> {
    use std::os::windows::fs::OpenOptionsExt;
    /// All entrances are taken for a moment, until the service has opened another one.
    const BUSY: i32 = 231;
    /// The service may see who is calling, but not act as them.
    const SHOW_WHO: u32 = 0x0001_0000;
    let mut options = std::fs::OpenOptions::new();
    options.access_mode(crate::CALLER_RIGHTS).security_qos_flags(SHOW_WHO);
    let started = std::time::Instant::now();
    loop {
        match options.open(crate::for_administrators(socket)).or_else(|_| options.open(socket)) {
            Err(error) if error.raw_os_error() == Some(BUSY) && started.elapsed() < Duration::from_secs(2) => {
                std::thread::sleep(Duration::from_millis(10));
            }
            result => return result,
        }
    }
}

/// Downloading the list may take the service five minutes.
fn patience(request: &Request) -> Duration {
    Duration::from_secs(match request {
        Request::UpdateThreats => 930,
        // Two downloads, the second one large.
        Request::Update => 1830,
        _ => 10,
    })
}

fn send(reader: &mut BufReader<Stream>, request: &Request) -> Result<(), ClientError> {
    let mut line = serde_json::to_vec(request).map_err(bad)?;
    line.push(b'\n');
    reader.get_mut().write_all(&line).map_err(bad)
}

fn next(reader: &mut BufReader<Stream>) -> Result<Response, ClientError> {
    let mut line = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line).map_err(bad)? == 0 {
            return Err(ClientError::NotRunning);
        }
        // Blank lines only show that the service is alive.
        if !line.trim().is_empty() {
            return serde_json::from_str(&line).map_err(bad);
        }
    }
}

fn bad(error: impl std::fmt::Display) -> ClientError {
    ClientError::BadAnswer(error.to_string())
}
