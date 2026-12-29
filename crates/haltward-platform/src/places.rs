//! Where Windows keeps things, as the administrator set it.
//!
//! Environment variables usually say the same. But anyone can change their own, and programs that run as an
//! administrator would then trust the wrong folder.

use std::path::PathBuf;
use winreg::RegKey;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};

const VERSION: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion";
const PROFILES: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";

fn read(key: &str, name: &str, usual: &str) -> PathBuf {
    let text: Option<String> = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(key, KEY_READ)
        .and_then(|key| key.get_value(name))
        .ok();
    let drive = || windows().to_string_lossy().chars().take(2).collect::<String>();
    text.map(|text| if text.contains("%SystemDrive%") { text.replace("%SystemDrive%", &drive()) } else { text })
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .unwrap_or_else(|| usual.into())
}

pub fn windows() -> PathBuf {
    read(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "SystemRoot", r"C:\Windows")
}

pub fn program_files() -> PathBuf {
    read(VERSION, "ProgramFilesDir", r"C:\Program Files")
}

pub fn program_data() -> PathBuf {
    read(PROFILES, "ProgramData", r"C:\ProgramData")
}

pub fn shared_files() -> PathBuf {
    read(PROFILES, "Public", r"C:\Users\Public")
}

/// A program that comes with Windows, by its full path, so nobody can put another one in the way.
pub fn tool(name: &str) -> PathBuf {
    windows().join("System32").join(name)
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_places_exist() {
        let found = [super::windows(), super::program_files(), super::program_data(), super::shared_files()];
        assert!(found.iter().all(|place| place.is_dir()), "{found:?}");
        assert!(super::tool("cmd.exe").is_file());
    }
}
