//! Places and people on macOS.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

const DATA: &str = "/Library/Application Support/Haltward/data";
pub const REFUSED: &str = "macOS does not let Haltward look in:";

/// The account this program runs as. 0 for root.
pub fn me() -> u32 {
    rustix::process::geteuid().as_raw()
}

pub fn data() -> PathBuf {
    DATA.into()
}

pub fn folders() -> Vec<PathBuf> {
    let mut folders: Vec<PathBuf> =
        ["/Library/LaunchAgents", "/Library/LaunchDaemons", "/Users/Shared", "/private/tmp"].map(PathBuf::from).into();
    for home in fs::read_dir("/Users").into_iter().flatten().flatten() {
        let name = home.file_name();
        if name != "Shared" && !name.to_string_lossy().starts_with('.') && home.path().is_dir() {
            // macOS keeps Downloads and Desktop private, even from root. The helper in each account checks those.
            folders.push(home.path().join("Library/LaunchAgents"));
        }
    }
    folders
}

pub fn person_at_the_screen() -> u32 {
    fs::metadata("/dev/console").map_or(0, |info| info.uid())
}
