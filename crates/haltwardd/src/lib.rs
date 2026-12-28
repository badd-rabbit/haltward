//! The background service. It is the only part of Haltward that acts.
#![cfg(target_os = "macos")]

mod files;
mod handover;
mod helper;
mod helpers;
mod history;
mod links;
mod messages;
mod quarantine;
mod seen;
mod server;
mod service;
mod threats;

pub use helper::help;
pub use links::Links;
pub use service::{Config, run};
pub use threats::{Source, engine_with};

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Locks even if another thread failed while holding the lock: a guard must keep guarding.
fn lock<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}
