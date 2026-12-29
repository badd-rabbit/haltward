//! Where other programs connect, on Windows: two named pipes, one of them for administrators only.

use haltward_ipc::{CALLER_RIGHTS, MAX_MESSAGE, for_administrators};
use interprocess::os::windows::named_pipe::{PipeListener, PipeListenerOptions, PipeMode, PipeStream, pipe_mode};
use interprocess::os::windows::security_descriptor::SecurityDescriptor;
use recvmsg::{MsgBuf, RecvMsg};
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::time::{Duration, Instant};
use widestring::U16CString;

/// Only pipes that keep messages apart can say whether nothing has arrived yet, or the caller has gone.
type Listener = PipeListener<pipe_mode::Messages, pipe_mode::Bytes>;
type Pipe = PipeStream<pipe_mode::Messages, pipe_mode::Bytes>;

pub struct Door(Receiver<(Stream, u32)>);

impl Door {
    pub fn open(socket: &Path) -> io::Result<Self> {
        // SY is Windows itself, BA are administrators, OW is whoever started this, and AU is everyone signed in.
        let everyone = format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;0x{CALLER_RIGHTS:x};;;AU)");
        // The first call fails if a guard is already running, because each name is opened as new.
        let administrators = listen(&for_administrators(socket), "D:P(A;;GA;;;SY)(A;;GA;;;BA)")?;
        let everyone = listen(socket, &everyone)?;
        let (sender, connections) = sync_channel(4);
        receive(administrators, sender.clone(), |_| Some(0))?;
        receive(everyone, sender, haltward_platform::person_running)?;
        Ok(Self(connections))
    }

    /// The next connection and who made it. Nothing if it went wrong.
    pub fn next(&self) -> Option<(Stream, u32)> {
        let connection = self.0.recv();
        if connection.is_err() {
            // Cannot happen while both listeners run, and they never end.
            std::thread::sleep(Duration::from_millis(100));
        }
        connection.ok()
    }
}

fn listen(path: &Path, who: &str) -> io::Result<Listener> {
    let who = U16CString::from_str(who).map_err(io::Error::other)?;
    let mut options = PipeListenerOptions::new();
    options.security_descriptor = Some(SecurityDescriptor::deserialize(&who)?);
    options.mode = PipeMode::Messages;
    options.input_buffer_size_hint = MAX_MESSAGE as u32;
    options.output_buffer_size_hint = MAX_MESSAGE as u32;
    options.path(path).create().map_err(|error| match error.kind() {
        io::ErrorKind::PermissionDenied | io::ErrorKind::AddrInUse => {
            io::Error::new(io::ErrorKind::AddrInUse, "Haltward is already running")
        }
        _ => error,
    })
}

fn receive(
    listener: Listener,
    sender: SyncSender<(Stream, u32)>,
    who: impl Fn(u32) -> Option<u32> + Send + 'static,
) -> io::Result<()> {
    let listen = move || {
        loop {
            // Fails when a caller has already gone.
            let Ok(pipe) = listener.accept() else {
                std::thread::sleep(Duration::from_millis(5));
                continue;
            };
            let Some(user) = pipe.client_process_id().ok().and_then(&who) else { continue };
            if pipe.set_nonblocking(true).is_ok()
                && sender.send((Stream { pipe, arrived: vec![], reading: None, writing: None }, user)).is_err()
            {
                return;
            }
        }
    };
    std::thread::Builder::new().spawn(listen).map(drop)
}

/// A connection with time limits. Windows has none for pipes, so this looks again and again until time is up.
pub struct Stream {
    pipe: Pipe,
    /// Read from the pipe, but not handed over yet.
    arrived: Vec<u8>,
    reading: Option<Duration>,
    writing: Option<Duration>,
}

impl Stream {
    #[allow(clippy::unnecessary_wraps)]
    pub fn set_read_timeout(&mut self, limit: Option<Duration>) -> io::Result<()> {
        self.reading = limit;
        Ok(())
    }

    #[allow(clippy::unnecessary_wraps)]
    pub fn set_write_timeout(&mut self, limit: Option<Duration>) -> io::Result<()> {
        self.writing = limit;
        Ok(())
    }
}

/// Tries until there is a result, or no time left.
fn patiently(limit: Option<Duration>, mut attempt: impl FnMut() -> io::Result<Option<usize>>) -> io::Result<usize> {
    let started = Instant::now();
    loop {
        match attempt() {
            Ok(Some(size)) => return Ok(size),
            Ok(None) => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(error),
        }
        if limit.is_some_and(|limit| started.elapsed() >= limit) {
            return Err(io::ErrorKind::TimedOut.into());
        }
        // Answers follow each other quickly. After that, a slower look is enough.
        let quick = started.elapsed() < Duration::from_millis(50);
        std::thread::sleep(Duration::from_millis(if quick { 1 } else { 15 }));
    }
}

impl Read for Stream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.arrived.is_empty() {
            let size = match patiently(self.reading, || self.pipe.peek_msg_len().map(|size| (size > 0).then_some(size)))
            {
                Err(error) if error.kind() == io::ErrorKind::BrokenPipe => return Ok(0),
                result => result?,
            };
            // The caller decides how long a message is, so look at that before making room for it.
            if size > MAX_MESSAGE {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let mut message = MsgBuf::from(Vec::with_capacity(size));
            self.pipe.recv_msg(&mut message, None)?;
            self.arrived = message.filled_part().to_vec();
        }
        let size = buffer.len().min(self.arrived.len());
        buffer[..size].copy_from_slice(&self.arrived[..size]);
        self.arrived.drain(..size);
        Ok(size)
    }
}

impl Write for Stream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        // Windows takes a part completely or not at all. So each has to fit even while others are waiting.
        let bytes = &bytes[..bytes.len().min(MAX_MESSAGE / 8)];
        let result = patiently(self.writing, || self.pipe.write(bytes).map(|size| (size > 0).then_some(size)));
        // Otherwise closing the connection would wait for a caller who never reads.
        self.pipe.assume_flushed();
        result
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
