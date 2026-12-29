//! The background service. It is the only part of Haltward that acts.
#![cfg(any(target_os = "macos", target_os = "linux", windows))]

#[cfg(unix)]
#[path = "door_unix.rs"]
mod door;
#[cfg(windows)]
#[path = "door_windows.rs"]
mod door;
mod files;
#[cfg(target_os = "macos")]
mod handover;
#[cfg(target_os = "macos")]
mod helper;
#[cfg(target_os = "macos")]
mod helpers;
#[cfg(not(target_os = "macos"))]
#[path = "helpers_none.rs"]
mod helpers;
mod history;
mod links;
mod messages;
mod quarantine;
mod seen;
mod server;
mod service;
#[cfg(target_os = "linux")]
#[path = "system_linux.rs"]
mod system;
#[cfg(target_os = "macos")]
#[path = "system_macos.rs"]
mod system;
#[cfg(windows)]
#[path = "system_windows.rs"]
mod system;
mod threats;
mod updates;

#[cfg(target_os = "macos")]
pub use helper::help;
pub use links::Links;
pub use service::{Config, Stop, run};
pub use system::me;
pub use threats::{Source, engine_with};
pub use updates::Channel;

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Locks even if another thread failed while holding the lock: a guard must keep guarding.
fn lock<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}
