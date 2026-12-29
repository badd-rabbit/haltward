//! Places and people on Windows.

pub use haltward_platform::person_at_the_screen;
pub use haltward_platform::places::tool;
use haltward_platform::places::{program_data, program_files, shared_files, windows};
use std::path::{Component, Path, PathBuf, Prefix};
use std::process::{Command, Stdio};
use winreg::RegKey;
use winreg::enums::{HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ};

pub const REFUSED: &str = "Haltward may not look in:";

/// Beside the programs, where only administrators can create anything. In `C:\ProgramData`, where such data usually
/// goes, anyone could have prepared this folder in advance.
pub fn data() -> PathBuf {
    program_files().join(r"Haltward\data")
}

/// Lets only Windows itself and administrators look inside.
pub fn protect(folder: &Path) -> std::io::Result<()> {
    let done = Command::new(tool("icacls.exe"))
        .arg(folder)
        .args(["/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "/grant:r", "*S-1-5-32-544:(OI)(CI)F", "/q"])
        .output()?;
    if done.status.success() {
        return Ok(());
    }
    Err(std::io::Error::other(format!("{} could not be protected", folder.display())))
}

pub fn tar() -> PathBuf {
    tool("tar.exe")
}

/// Starts the installer of a new version. Windows leaves it alone when it stops this service.
pub fn launch(installer: &Path) -> std::io::Result<()> {
    use std::os::windows::process::CommandExt;
    const NO_WINDOW: u32 = 0x0800_0000;
    let mut command = Command::new(installer);
    // A program keeps the folder it was started from in use, so not the one that is cleaned up later.
    command.args(["--install", "--update", "new"]).current_dir(windows()).creation_flags(NO_WINDOW);
    command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().map(drop)
}

/// The account this program runs as. 0 for Windows itself.
pub fn me() -> u32 {
    use std::sync::OnceLock;
    static ME: OnceLock<u32> = OnceLock::new();
    *ME.get_or_init(|| haltward_platform::person_running(std::process::id()).unwrap_or(u32::MAX))
}

const STARTUP: &str = r"Microsoft\Windows\Start Menu\Programs\Startup";

pub fn folders() -> Vec<PathBuf> {
    let shared = shared_files();
    let mut folders =
        vec![shared.join("Downloads"), shared.join("Desktop"), program_data().join(STARTUP), windows().join("Temp")];
    for (account, home) in homes() {
        folders.push(home.join(r"AppData\Local\Temp"));
        folders.push(home.join(r"AppData\Roaming").join(STARTUP));
        // Windows knows Downloads only by this number.
        for (number, usual) in [("{374DE290-123F-4565-9164-39C4925E467B}", "Downloads"), ("Desktop", "Desktop")] {
            let moved = moved(&account, number).and_then(|place| chosen(&place, &home));
            // Without the person signed in, nobody can tell where they moved it. OneDrive is by far the usual place.
            let guesses = [home.join(usual), home.join("OneDrive").join(usual)];
            match moved {
                Some(moved) => folders.push(moved),
                None => folders.extend(guesses.into_iter().filter(|guess| guess.is_dir())),
            }
        }
    }
    folders.sort();
    folders.dedup();
    folders
}

/// Home folders of people, not of services, with the name of their account.
fn homes() -> Vec<(String, PathBuf)> {
    const PROFILES: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
    let Ok(profiles) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(PROFILES, KEY_READ) else {
        return vec![];
    };
    let is_person = |account: &String| account.starts_with("S-1-5-21-") || account.starts_with("S-1-12-1-");
    let home = |account: String| {
        let home: String =
            profiles.open_subkey_with_flags(&account, KEY_READ).ok()?.get_value("ProfileImagePath").ok()?;
        let home = PathBuf::from(home);
        home.is_dir().then_some((account, home))
    };
    profiles.enum_keys().flatten().filter(is_person).filter_map(home).collect()
}

/// Where this person keeps the folder. Only known while they are signed in.
fn moved(account: &str, folder: &str) -> Option<String> {
    let path = format!(r"{account}\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders");
    RegKey::predef(HKEY_USERS).open_subkey_with_flags(path, KEY_READ).ok()?.get_value(folder).ok()
}

/// The person can write anything there, and the guard may look everywhere. So only places where people keep their
/// own files count, and never a whole drive or home folder.
fn chosen(place: &str, home: &Path) -> Option<PathBuf> {
    let start = "%USERPROFILE%";
    let path = match place.get(..start.len()) {
        Some(first) if first.eq_ignore_ascii_case(start) => {
            home.join(place[start.len()..].trim_start_matches(['\\', '/']))
        }
        _ => PathBuf::from(place),
    };
    let mut parts = path.components();
    let on_drive = matches!(parts.next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_)))
        && parts.next() == Some(Component::RootDir);
    let names: Vec<String> = parts
        .map(|part| match part {
            Component::Normal(name) => Some(name.to_string_lossy().to_lowercase()),
            _ => None,
        })
        .collect::<Option<_>>()?;
    const NOT_THEIRS: &[&str] = &["windows", "program files", "program files (x86)", "programdata", "users"];
    let is_inside_home = path.starts_with(home) && path != home;
    let is_theirs = names.first().is_some_and(|first| !NOT_THEIRS.contains(&first.as_str()));
    (on_drive && (is_inside_home || is_theirs)).then_some(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_chosen_folder_cannot_lead_the_guard_astray() {
        let home = Path::new(r"C:\Users\Ann B");
        let of = |place: &str| chosen(place, home);
        assert_eq!(of(r"%USERPROFILE%\Downloads"), Some(r"C:\Users\Ann B\Downloads".into()));
        assert_eq!(of(r"C:\Users\Ann B\OneDrive\Desktop"), Some(r"C:\Users\Ann B\OneDrive\Desktop".into()));
        assert_eq!(of(r"D:\Downloads"), Some(r"D:\Downloads".into()));
        for wrong in [
            "",
            r"%USERPROFILE%",
            r"C:\",
            r"D:\",
            r"C:\Users\Bob\Downloads",
            r"C:\Windows\System32",
            r"\\server\share\Downloads",
            r"D:\a\..\..\Windows",
            "Downloads",
        ] {
            assert_eq!(of(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn the_folders_of_the_person_running_this_are_found() {
        let home = std::env::home_dir().unwrap();
        assert!(homes().iter().any(|(_, found)| *found == home), "{:?}", homes());
        assert!(folders().iter().any(|folder| folder.ends_with("Downloads") && folder.starts_with(&home)));
    }
}
