//! Everything that differs between operating systems lives here.

#[cfg(target_os = "macos")]
mod dns;
mod process;
mod stop;

#[cfg(target_os = "macos")]
pub use dns::SystemNetwork;
pub use process::{ProcessEvent, ProcessWatcher, WatchError};
pub use stop::{StopError, stop};
