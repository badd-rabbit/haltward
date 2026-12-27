//! How the helper in someone's account hands open files to the guard, and gets them back.
//!
//! macOS decides who may open a file, not who may read one that is already open. So the helper opens it and
//! passes it on. The two take turns, one message each. The guard trusts nothing the helper says: any program
//! in that account could pretend to be the helper.

use crate::files::Access;
use haltward_ipc::MAX_MESSAGE;
use rustix::fd::{AsFd, OwnedFd};
use rustix::io::FdFlags;
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer, SendAncillaryMessage, SendFlags,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{self, IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FromHelper {
    /// Sent about once a second. While `asking`, macOS is waiting for the person to answer.
    Folders {
        access: Access,
        asking: Vec<PathBuf>,
    },
    /// Comes with the open file.
    File {
        path: PathBuf,
    },
    Removed {
        error: Option<String>,
    },
    Restored {
        error: Option<String>,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToHelper {
    Fine,
    CheckAgain,
    /// Delete the file just handed over. A copy is in quarantine.
    Remove,
    /// Put this file back. Comes with the open file.
    Restore {
        path: PathBuf,
        mode: u32,
    },
}

pub struct Link {
    stream: UnixStream,
}

impl Link {
    pub fn new(stream: UnixStream) -> Self {
        Self { stream }
    }

    pub fn send(&self, message: &impl Serialize, file: Option<&File>) -> io::Result<()> {
        let mut line = serde_json::to_vec(message)?;
        line.push(b'\n');
        let mut sent = 0;
        while sent < line.len() {
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
            let mut control = SendAncillaryBuffer::new(&mut space);
            let files = file.map(|file| [file.as_fd()]);
            if let Some(files) = files.as_ref().filter(|_| sent == 0) {
                control.push(SendAncillaryMessage::ScmRights(files));
            }
            match rustix::net::sendmsg(&self.stream, &[IoSlice::new(&line[sent..])], &mut control, SendFlags::empty()) {
                Ok(count) => sent += count,
                Err(rustix::io::Errno::INTR) => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    /// Waits for one message. The other side never sends two in a row, so nothing can follow the line.
    pub fn receive<T: DeserializeOwned>(&self) -> io::Result<(T, Option<File>)> {
        let mut line = vec![];
        let mut file = None;
        let mut chunk = [0; 4096];
        while line.last() != Some(&b'\n') {
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
            let mut control = RecvAncillaryBuffer::new(&mut space);
            let mut into = [IoSliceMut::new(&mut chunk)];
            let count = match rustix::net::recvmsg(&self.stream, &mut into, &mut control, RecvFlags::empty()) {
                Ok(message) => message.bytes,
                Err(rustix::io::Errno::INTR) => continue,
                Err(error) => return Err(error.into()),
            };
            for message in control.drain() {
                if let RecvAncillaryMessage::ScmRights(files) = message {
                    for received in files {
                        rustix::io::fcntl_setfd(&received, FdFlags::CLOEXEC)?;
                        file = Some(received);
                    }
                }
            }
            if count == 0 || line.len() > MAX_MESSAGE {
                return Err(io::ErrorKind::InvalidData.into());
            }
            line.extend_from_slice(&chunk[..count]);
        }
        Ok((serde_json::from_slice(&line)?, file.map(|fd: OwnedFd| File::from(fd))))
    }
}
