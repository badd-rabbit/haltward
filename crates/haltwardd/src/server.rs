//! Answers the terminal app, the notifier and, later, the window.

use crate::service::Service;
use haltward_ipc::{MAX_MESSAGE, Request, Response};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::mpsc::RecvTimeoutError;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const PATIENCE: Duration = Duration::from_secs(10);
const HEARTBEAT: Duration = Duration::from_secs(30);
const MOST_PER_USER: usize = 16;
const MOST: usize = 64;

pub fn listen(socket: &Path) -> io::Result<UnixListener> {
    if UnixStream::connect(socket).is_ok() {
        return Err(io::Error::new(io::ErrorKind::AddrInUse, "Haltward is already running"));
    }
    match std::fs::remove_file(socket) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let listener = UnixListener::bind(socket)?;
    // Everyone may connect. What they may see depends on who they are.
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o666))?;
    Ok(listener)
}

pub fn serve(listener: &UnixListener, service: &Arc<Service>) {
    let open: Arc<Mutex<HashMap<u32, usize>>> = Arc::default();
    for stream in listener.incoming() {
        let Ok(stream) = stream else {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        };
        // Ask the system who is calling. Nothing in the message can change this.
        let Ok((user, _)) = nix::unistd::getpeereid(&stream) else { continue };
        let user = user.as_raw();
        {
            let mut open = crate::lock(&open);
            if open.values().sum::<usize>() >= MOST || open.get(&user).is_some_and(|n| *n >= MOST_PER_USER) {
                continue;
            }
            *open.entry(user).or_default() += 1;
        }
        let slot = Slot { open: Arc::clone(&open), user };
        let service = Arc::clone(service);
        // If no thread can start, `slot` is dropped and the place is free again.
        let _ = std::thread::Builder::new().spawn(move || {
            let _slot = slot;
            let _ = converse(stream, user, &service);
        });
    }
}

struct Slot {
    open: Arc<Mutex<HashMap<u32, usize>>>,
    user: u32,
}

impl Drop for Slot {
    fn drop(&mut self) {
        if let Some(count) = crate::lock(&self.open).get_mut(&self.user) {
            *count = count.saturating_sub(1);
        }
    }
}

fn converse(mut stream: UnixStream, user: u32, service: &Service) -> io::Result<()> {
    stream.set_write_timeout(Some(PATIENCE))?;
    let mut rest = vec![];
    while let Some(line) = read_line(&mut stream, &mut rest)? {
        let request = match serde_json::from_slice::<Request>(&line) {
            Ok(request) => request,
            Err(_) => return send(&mut stream, &Response::Error("That request was not understood.".into())),
        };
        if request == Request::Watch {
            return watch(&mut stream, user, service);
        }
        // Root needs no helper, and must never take orders from one.
        if request == Request::Helper && (user != 0 || rustix::process::geteuid().is_root()) {
            return service.work_with_helper(stream, user);
        }
        send(&mut stream, &service.answer(request, user))?;
    }
    Ok(())
}

/// Reads one line. The whole line must arrive in time, so a slow sender cannot hold a place for long.
fn read_line(stream: &mut UnixStream, rest: &mut Vec<u8>) -> io::Result<Option<Vec<u8>>> {
    let started = Instant::now();
    let mut chunk = [0; 4096];
    loop {
        if let Some(end) = rest.iter().position(|b| *b == b'\n') {
            let mut line: Vec<u8> = rest.drain(..=end).collect();
            line.pop();
            return Ok(Some(line));
        }
        let left = PATIENCE.saturating_sub(started.elapsed());
        if rest.len() > MAX_MESSAGE || left.is_zero() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        stream.set_read_timeout(Some(left))?;
        match stream.read(&mut chunk)? {
            0 => return Ok(None),
            n => rest.extend_from_slice(&chunk[..n]),
        }
    }
}

fn watch(stream: &mut UnixStream, user: u32, service: &Service) -> io::Result<()> {
    let events = service.subscribe(user);
    // Shows the listener that it will not miss anything from here on.
    stream.write_all(b"\n")?;
    loop {
        match events.recv_timeout(HEARTBEAT) {
            Ok(event) => send(stream, &Response::Event(event))?,
            // An empty line notices when the other side has gone.
            Err(RecvTimeoutError::Timeout) => stream.write_all(b"\n")?,
            Err(RecvTimeoutError::Disconnected) => return Ok(()),
        }
    }
}

fn send(stream: &mut UnixStream, response: &Response) -> io::Result<()> {
    let mut line = serde_json::to_vec(response)?;
    line.push(b'\n');
    stream.write_all(&line)
}
