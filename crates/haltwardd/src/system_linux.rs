//! Places and people on Linux.

use crate::quarantine::open_path;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::Command;

const DATA: &str = "/var/lib/haltward";
pub const REFUSED: &str = "Haltward cannot watch everything, because there are too many folders or it may not look in:";

/// The account this program runs as. 0 for root.
pub fn me() -> u32 {
    rustix::process::geteuid().as_raw()
}

pub fn data() -> PathBuf {
    DATA.into()
}

pub fn folders() -> Vec<PathBuf> {
    // Shared places, and those that start programs by themselves.
    let mut folders: Vec<PathBuf> =
        ["/tmp", "/var/tmp", "/dev/shm", "/etc/systemd/system", "/etc/xdg/autostart", "/etc/cron.d"]
            .map(PathBuf::from)
            .into();
    for home in homes(&fs::read_to_string("/etc/passwd").unwrap_or_default()) {
        let Ok(home) = home.canonicalize() else { continue };
        let choices = home.join(".config/user-dirs.dirs");
        let mut text = String::new();
        // The person can write anything here, and this runs as root.
        let _ = open_path(&choices).map(|file| file.take(65_536).read_to_string(&mut text));
        folders.push(chosen(&text, "XDG_DOWNLOAD_DIR", &home).unwrap_or_else(|| home.join("Downloads")));
        folders.push(chosen(&text, "XDG_DESKTOP_DIR", &home).unwrap_or_else(|| home.join("Desktop")));
        folders.extend([".config/autostart", ".config/systemd/user"].map(|place| home.join(place)));
    }
    folders
}

/// Home folders of people, not of services.
fn homes(passwd: &str) -> Vec<PathBuf> {
    let person = |line: &str| {
        let fields: Vec<&str> = line.split(':').collect();
        let number: u32 = fields.get(2)?.parse().ok()?;
        let home = Path::new(*fields.get(5)?);
        ((1000..60000).contains(&number) && home.components().count() > 2).then(|| home.to_path_buf())
    };
    passwd.lines().filter_map(person).collect()
}

/// A folder the person chose, for example because theirs has a name in another language. Only places where
/// people keep their own files count, and never the whole home folder.
fn chosen(text: &str, name: &str, home: &Path) -> Option<PathBuf> {
    let value = text.lines().find_map(|line| line.trim().strip_prefix(name)?.strip_prefix('='))?.trim_matches('"');
    let path = match value.strip_prefix("$HOME/") {
        Some(inside) => home.join(inside),
        None => PathBuf::from(value),
    };
    let plain = !path.components().any(|part| matches!(part, std::path::Component::ParentDir));
    let own = [home, Path::new("/mnt"), Path::new("/media"), Path::new("/run/media")];
    (plain && own.iter().any(|place| path.starts_with(place) && path != **place)).then_some(path)
}

pub fn tar() -> PathBuf {
    "/usr/bin/tar".into()
}

/// Starts the installer of a new version. systemd ends everything a service started when it stops it, so the
/// installer runs as a service of its own.
pub fn launch(installer: &Path) -> io::Result<()> {
    let mut command = Command::new("/usr/bin/systemd-run");
    command.args(["--quiet", "--collect", "--unit=haltward-update", "--"]).arg(installer);
    let output = command.args(["--install", "--update", "new"]).output()?;
    if output.status.success() {
        return Ok(());
    }
    Err(io::Error::other(String::from_utf8_lossy(&output.stderr).trim().to_string()))
}

/// The person using the screen, or 0 if nobody is signed in.
pub fn person_at_the_screen() -> u32 {
    let seat = fs::read_to_string("/run/systemd/seats/seat0").unwrap_or_default();
    let user = seat.lines().find_map(|line| line.strip_prefix("ACTIVE_UID="));
    // The sign-in screen has an account of its own.
    user.and_then(|user| user.parse().ok()).filter(|user| (1000..60000).contains(user)).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_folders_of_people_are_found() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\nann:x:1000:1000:Ann:/home/ann:/bin/bash\n\
            odd:x:1001:1001::/:/bin/sh\nnobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\nbroken\n";
        assert_eq!(homes(passwd), [PathBuf::from("/home/ann")]);
    }

    #[test]
    fn a_chosen_folder_cannot_lead_the_guard_astray() {
        let home = Path::new("/home/ann");
        let of = |value: &str| chosen(&format!("# x\nXDG_DOWNLOAD_DIR=\"{value}\"\n"), "XDG_DOWNLOAD_DIR", home);
        assert_eq!(of("$HOME/Letöltések"), Some("/home/ann/Letöltések".into()));
        assert_eq!(of("/mnt/big/Downloads"), Some("/mnt/big/Downloads".into()));
        for wrong in ["$HOME/", "/", "/etc", "/mnt", "$HOME/../bob", "Downloads", ""] {
            assert_eq!(of(wrong), None, "{wrong}");
        }
    }
}
