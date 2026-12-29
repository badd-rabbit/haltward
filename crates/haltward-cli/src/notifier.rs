//! Shows notifications on Windows while someone is signed in, without a window of its own. The other systems start
//! `haltward notifier` instead, because nothing appears on the screen there.
#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
mod safe;
#[cfg(windows)]
mod toast;

#[cfg(windows)]
fn main() {
    loop {
        if let Ok(client) = haltward_ipc::Client::connect(std::path::Path::new(haltward_ipc::SOCKET)) {
            let _ = client.watch(|event| toast::show(&event));
        }
        std::thread::sleep(std::time::Duration::from_secs(5));
    }
}

#[cfg(not(windows))]
fn main() {}
