//! What installing has in common on every system. The rest is in `install_macos.rs`, `install_linux.rs` and
//! `install_windows.rs`.

use crate::shell;
use haltward_ipc::{Client, GuardState, Request, Response};
use std::fs;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
#[path = "install_linux.rs"]
mod system;
#[cfg(target_os = "macos")]
#[path = "install_macos.rs"]
mod system;
#[cfg(windows)]
#[path = "install_windows.rs"]
mod system;
pub use system::*;

#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Keep {
    /// Leave quarantined files where they are.
    Keep,
    /// Delete quarantined files for good.
    Delete,
}

#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Step {
    /// This is a new version. If it does not work, the one before comes back.
    New,
    /// This is the version before.
    Back,
}

/// Replaces the installed version with this one. The guard starts this, so there is nobody to ask, and settings,
/// history and quarantine stay whatever happens.
pub fn update(step: Step) -> Result<u8, String> {
    if !is_root() {
        return Err("The guard does this by itself. Use `haltward update`.".into());
    }
    if step == Step::Back {
        return put_in_place().map(|()| 0);
    }
    let before = haltwardd::Config::installed().data.join("updates/before");
    remove(&before)
        .and_then(|()| keep_copy(&before))
        .map_err(|e| format!("Nothing was changed, because the version before could not be kept: {e}"))?;
    let Err(error) = put_in_place() else { return Ok(0) };
    let back = Command::new(before.join(PROGRAM)).args(["--install", "--update", "back"]).status();
    let result = if back.is_ok_and(|status| status.success()) { "is back" } else { "could not be put back" };
    Err(format!("The new version did not work, and the one before {result}: {error}"))
}

const PROGRAM: &str = if cfg!(windows) { "haltward.exe" } else { "haltward" };

/// Asked as the person, not as root, because it changes their own profile.
pub fn offer_shell(cli: &Path) {
    if !io::stdin().is_terminal() || shell::is_on() {
        return;
    }
    println!("\nHaltward can also check each command when you press Enter, before it runs.");
    println!("This adds one line to your terminal's settings. \"haltward shell off\" removes it.");
    print!("Turn it on? [y/N] ");
    let _ = io::stdout().flush();
    let mut answer = String::new();
    let _ = io::stdin().lock().read_line(&mut answer);
    if matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        let _ = Command::new(cli).args(["shell", "on"]).status();
    }
}

pub fn ask_about_quarantine(held: usize) -> Keep {
    if !io::stdin().is_terminal() {
        return Keep::Keep;
    }
    print!("Quarantine holds {held} dangerous file(s). Type \"delete\" to delete them, or press Return to keep them: ");
    let _ = io::stdout().flush();
    let mut answer = String::new();
    let _ = io::stdin().lock().read_line(&mut answer);
    if answer.trim().eq_ignore_ascii_case("delete") { Keep::Delete } else { Keep::Keep }
}

#[cfg(unix)]
pub fn list() -> std::path::PathBuf {
    LIST.into()
}

#[cfg(unix)]
pub fn is_root() -> bool {
    rustix::process::geteuid().is_root()
}

#[cfg(unix)]
pub fn with_password(args: &[&str]) -> Result<u8, String> {
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let status = Command::new("/usr/bin/sudo").arg("--").arg(me).args(args).status().map_err(|e| e.to_string())?;
    Ok(status.code().and_then(|c| u8::try_from(c).ok()).unwrap_or(2))
}

pub fn wait_until_running() -> Result<(), String> {
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(20) {
        let answer = Client::connect(Path::new(haltward_ipc::SOCKET)).and_then(|mut c| c.ask(&Request::Status));
        if let Ok(Response::Status(status)) = answer
            // Files also waits for the helper, which only starts once someone is signed in.
            && status.guards.iter().all(|g| g.state != GuardState::Failed || g.name == "Files")
        {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Err("the background guard did not start".into())
}

/// Who may use a file. Windows takes that from the folder it is in.
#[cfg_attr(windows, allow(clippy::unnecessary_wraps))]
fn allow(path: &Path, mode: u32) -> io::Result<()> {
    #[cfg(unix)]
    return fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(mode));
    #[cfg(windows)]
    {
        let _ = (path, mode);
        Ok(())
    }
}

pub fn folder(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)?;
    allow(path, 0o755)
}

/// Writes a new file, so it belongs to the administrator. `fs::copy` would keep the owner on macOS, and anyone
/// able to change these programs could run anything as an administrator. On Windows it would also keep the mark of a
/// download, and Windows would ask about each program.
pub fn copy(from: &Path, to: &Path, mode: u32) -> io::Result<()> {
    io::copy(&mut fs::File::open(from)?, &mut fs::File::create_new(to)?)?;
    allow(to, mode)
}

/// Like `copy`, for a folder of files. Anything else inside is not something we built.
#[cfg(unix)]
pub fn copy_folder(from: &Path, to: &Path) -> io::Result<()> {
    folder(to)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let (kind, to) = (entry.file_type()?, to.join(entry.file_name()));
        if kind.is_dir() {
            copy_folder(&entry.path(), &to)?;
        } else if kind.is_file() {
            let runs = std::os::unix::fs::MetadataExt::mode(&entry.metadata()?) & 0o100 != 0;
            copy(&entry.path(), &to, if runs { 0o755 } else { 0o644 })?;
        } else {
            return Err(io::Error::other(format!("{} is not an ordinary file", entry.path().display())));
        }
    }
    Ok(())
}

pub fn write(path: &Path, text: impl AsRef<[u8]>, mode: u32) -> io::Result<()> {
    fs::write(path, text)?;
    allow(path, mode)
}

pub fn remove(path: &Path) -> io::Result<()> {
    let result = match path.symlink_metadata() {
        Ok(info) if info.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(error) => Err(error),
    };
    result.or_else(|error| if error.kind() == io::ErrorKind::NotFound { Ok(()) } else { Err(error) })
}
