//! Where other programs connect, on macOS and Linux: a socket.

use std::io;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::time::Duration;

pub type Stream = UnixStream;

pub struct Door(UnixListener);

impl Door {
    pub fn open(socket: &Path) -> io::Result<Self> {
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
        Ok(Self(listener))
    }

    /// The next connection and who made it. Nothing if it went wrong.
    pub fn next(&self) -> Option<(Stream, u32)> {
        let Ok((stream, _)) = self.0.accept() else {
            std::thread::sleep(Duration::from_millis(100));
            return None;
        };
        let user = caller(&stream)?;
        Some((stream, user))
    }
}

#[cfg(target_os = "macos")]
fn caller(stream: &UnixStream) -> Option<u32> {
    nix::unistd::getpeereid(stream).ok().map(|(user, _)| user.as_raw())
}

#[cfg(target_os = "linux")]
fn caller(stream: &UnixStream) -> Option<u32> {
    rustix::net::sockopt::socket_peercred(stream).ok().map(|caller| caller.uid.as_raw())
}
