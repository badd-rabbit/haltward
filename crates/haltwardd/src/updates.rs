//! Keeps Haltward itself up to date.
//!
//! This installs programs with administrator rights and asks nobody, so only a signed, newer release counts, and the
//! signature is checked before anything in it is used. The new version's own installer does the work, outside this
//! service, because it has to stop it. If that fails, it puts the old programs back.

use crate::threats::{FetchError, fetch};
use crate::{lock, system};
use haltward_ipc::{Guard, GuardState};
use haltward_pack::{Archive, Release, open_release, parse_key};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const PUBLIC_KEY: &str = include_str!("../../../rules/release.pub");
const LINK: &str = include_str!("../../../rules/release.url");
/// The name of the signed file beside the archives.
const RELEASE: &str = "release.signed";
const PAGE: &str = "https://badd-rabbit.github.io/haltward";

pub const FIRST_LOOK: u64 = 10 * 60;
pub const LOOK_EVERY: u64 = 24 * 3600;
pub const RETRY_EVERY: u64 = 3600;
const ASK_AGAIN: Duration = Duration::from_secs(60);
/// A version that cannot be installed must not stop the guard again and again.
const MOST_TRIES: u32 = 3;
const LARGEST_RELEASE: u64 = 64 * 1024;
const LARGEST_ARCHIVE: u64 = 512 * 1024 * 1024;

/// Where new versions come from.
pub struct Channel {
    pub key: [u8; 32],
    /// The folder on the web, with a slash at the end.
    pub link: String,
    pub system: &'static str,
    pub version: &'static str,
    /// Starts the installer of the new version, so that it outlives this service.
    pub launch: fn(&Path) -> std::io::Result<()>,
}

impl Channel {
    /// Nothing for systems without ready-made programs.
    pub fn installed() -> Option<Self> {
        let system = if cfg!(target_os = "macos") {
            "macos"
        } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            "linux-x64"
        } else if cfg!(all(windows, target_arch = "x86_64")) {
            "windows-x64"
        } else {
            return None;
        };
        // `scripts/release/try.sh` builds one guard that looks elsewhere, to try a whole update. Never set otherwise.
        let key = parse_key(option_env!("HALTWARD_TEST_KEY").unwrap_or(PUBLIC_KEY))?;
        let link = option_env!("HALTWARD_TEST_LINK").unwrap_or(LINK).trim().into();
        Some(Self { key, link, system, version: env!("CARGO_PKG_VERSION"), launch: system::launch })
    }
}

/// What looking for a new version led to.
#[derive(Debug, PartialEq, Eq)]
pub enum Found {
    /// Nothing was ever published.
    NothingYet,
    /// Nothing newer than this one, or one that was given up.
    NothingNewer,
    /// This version is being installed.
    Installing(String),
}

/// Outlives the restart that comes with an update.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
struct Tried {
    version: String,
    times: u32,
}

pub struct Updates {
    channel: Channel,
    folder: PathBuf,
    tried: Mutex<Tried>,
    /// When the newest version was last asked for. Held meanwhile, so only one update runs at a time.
    asked: Mutex<Option<Instant>>,
}

impl Updates {
    pub fn new(channel: Channel, data: &Path) -> Self {
        let folder = data.join("updates");
        let tried = fs::read(folder.join("tried.json")).ok().and_then(|bytes| serde_json::from_slice(&bytes).ok());
        Self { channel, folder, tried: Mutex::new(tried.unwrap_or_default()), asked: Mutex::default() }
    }

    pub fn status(&self, on: bool) -> Guard {
        let mine = self.channel.version;
        let tried = lock(&self.tried);
        let failed = tried.times >= MOST_TRIES && tried.version != mine;
        let (state, detail) = if failed {
            (GuardState::Paused, format!("Version {} could not be installed. Get it from {PAGE}.", tried.version))
        } else if on {
            (GuardState::On, format!("This is version {mine}. Newer ones are installed by themselves."))
        } else {
            (GuardState::Off, format!("This is version {mine}. Newer ones are not installed by themselves."))
        };
        Guard { name: "Updates".into(), state, detail }
    }

    /// Starts installing a newer version, if there is one, and says which.
    pub fn update(&self) -> Result<Found, String> {
        let mut asked = lock(&self.asked);
        let result = self.look(false);
        *asked = Some(Instant::now());
        result
    }

    /// For someone who does not want to wait. Anyone on this computer may ask, so asking often costs nothing.
    pub fn update_now(&self) -> Result<Found, String> {
        let mut asked = lock(&self.asked);
        if asked.is_some_and(|when| when.elapsed() < ASK_AGAIN) {
            return Err("it just looked for a new version. Try again in a minute.".into());
        }
        let result = self.look(true);
        *asked = Some(Instant::now());
        result
    }

    fn look(&self, insist: bool) -> Result<Found, String> {
        // Leaves nothing from last time, such as a copy of the previous version.
        for old in ["new", "before", RELEASE, "archive.part"] {
            remove(&self.folder.join(old)).map_err(|e| e.to_string())?;
        }
        fs::create_dir_all(&self.folder).map_err(|e| e.to_string())?;
        let signed = self.folder.join(RELEASE);
        match fetch(&format!("{}{RELEASE}", self.channel.link), &signed, LARGEST_RELEASE) {
            Err(FetchError::Missing) => return Ok(Found::NothingYet),
            result => result?,
        }
        let bytes = fs::read(&signed).map_err(|e| e.to_string())?;
        let release = open_release(&bytes, &self.channel.key).map_err(|e| match e {
            haltward_pack::PackError::NotAPack => "what was found is not a new version.".into(),
            error => format!("{error}."),
        })?;
        let _ = remove(&signed);
        if !release.is_newer_than(self.channel.version) {
            return Ok(Found::NothingNewer);
        }
        let times = Some(&*lock(&self.tried)).filter(|tried| tried.version == release.version).map_or(0, |t| t.times);
        if times >= MOST_TRIES && !insist {
            return Ok(Found::NothingNewer);
        }
        let installer = self.prepare(&release)?;
        self.remember(Tried { version: release.version.clone(), times: times + 1 })?;
        (self.channel.launch)(&installer).map_err(|e| e.to_string())?;
        Ok(Found::Installing(release.version))
    }

    /// Downloads and unpacks. Everything stays in a folder that only an administrator can open.
    fn prepare(&self, release: &Release) -> Result<PathBuf, String> {
        let archive: &Archive = release.archive(self.channel.system).ok_or("there is none for this system.")?;
        let (part, new) = (self.folder.join("archive.part"), self.folder.join("new"));
        fetch(&format!("{}{}", self.channel.link, archive.name()), &part, archive.size.min(LARGEST_ARCHIVE))?;
        if !archive.fits(&part).map_err(|e| e.to_string())? {
            let _ = remove(&part);
            return Err("the download was not complete.".into());
        }
        fs::create_dir(&new).map_err(|e| e.to_string())?;
        // Root would otherwise also take over the owner of each file, who is only a number in the archive.
        let keep = if cfg!(unix) { &["--no-same-owner"][..] } else { &[] };
        let output = Command::new(system::tar()).args(keep).arg("-xzf").arg(&part).arg("-C").arg(&new).output();
        let _ = remove(&part);
        let output = output.map_err(|e| e.to_string())?;
        if !output.status.success() {
            return Err(String::from_utf8_lossy(&output.stderr).trim().into());
        }
        let installer = new.join(if cfg!(windows) { "haltward.exe" } else { "haltward" });
        if installer.is_file() { Ok(installer) } else { Err("the new version has no installer.".into()) }
    }

    fn remember(&self, tried: Tried) -> Result<(), String> {
        let bytes = serde_json::to_vec(&tried).map_err(|e| e.to_string())?;
        fs::write(self.folder.join("tried.json"), bytes).map_err(|e| e.to_string())?;
        *lock(&self.tried) = tried;
        Ok(())
    }
}

fn remove(path: &Path) -> std::io::Result<()> {
    let result = if path.is_dir() { fs::remove_dir_all(path) } else { fs::remove_file(path) };
    result.or_else(|error| if error.kind() == std::io::ErrorKind::NotFound { Ok(()) } else { Err(error) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::threats::tests::website;
    use haltward_pack::{public_key, seal_release};

    const SECRET: [u8; 32] = [5; 32];

    /// Instead of installing, leaves a mark beside the installer.
    fn mark(installer: &Path) -> std::io::Result<()> {
        fs::write(installer.with_file_name("started"), "")
    }

    fn updates(data: &Path, answers: Vec<Vec<u8>>) -> Updates {
        let link = website(answers).replace("threats.pack", "");
        let channel = Channel { key: public_key(&SECRET), link, system: "test", version: "0.1.0", launch: mark };
        Updates::new(channel, data)
    }

    /// An archive with an installer, and the release that names it.
    fn made(version: &str, name: &str) -> (Vec<u8>, Vec<u8>) {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(name), "program").unwrap();
        let file = dir.path().join("haltward-test.tar.gz");
        let tar = Command::new(system::tar()).arg("-czf").arg(&file).arg("-C").arg(dir.path()).arg(name).status();
        assert!(tar.unwrap().success());
        let release = Release { version: version.into(), archives: vec![Archive::of(&file).unwrap()] };
        (seal_release(&release, &SECRET).unwrap(), fs::read(&file).unwrap())
    }

    const INSTALLER: &str = if cfg!(windows) { "haltward.exe" } else { "haltward" };

    #[test]
    fn a_newer_signed_version_is_installed() {
        let dir = tempfile::tempdir().unwrap();
        let (release, archive) = made("0.2.0", INSTALLER);
        let updates = updates(dir.path(), vec![release, archive]);
        assert_eq!(updates.update(), Ok(Found::Installing("0.2.0".into())));
        assert!(dir.path().join("updates/new/started").exists());
        assert!(!dir.path().join("updates/archive.part").exists());
        assert!(updates.update_now().unwrap_err().contains("in a minute"));
    }

    #[test]
    fn nothing_else_is_ever_started() {
        let forged = {
            let (_, archive) = made("0.2.0", INSTALLER);
            let release = Release { version: "0.2.0".into(), archives: vec![] };
            (seal_release(&release, &[6; 32]).unwrap(), archive)
        };
        let (release, mut changed) = made("0.2.0", INSTALLER);
        *changed.last_mut().unwrap() ^= 1;
        let (short, cut) = made("0.2.0", INSTALLER);
        let cut = cut[..cut.len() / 2].to_vec();
        for (release, archive) in [forged, (release, changed), (short, cut), made("0.2.0", "something-else")] {
            let dir = tempfile::tempdir().unwrap();
            let updates = updates(dir.path(), vec![release, archive]);
            assert!(updates.update().is_err());
            assert!(!dir.path().join("updates/new/started").exists());
            assert!(!dir.path().join("updates/tried.json").exists(), "a bad download is not a try");
        }
        for version in ["0.1.0", "0.0.9"] {
            let dir = tempfile::tempdir().unwrap();
            let (release, archive) = made(version, INSTALLER);
            assert_eq!(updates(dir.path(), vec![release, archive]).update(), Ok(Found::NothingNewer));
            assert!(!dir.path().join("updates/new").exists());
        }
    }

    #[test]
    fn before_the_first_release_nobody_sees_an_error() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(updates(dir.path(), vec![vec![]]).update_now(), Ok(Found::NothingYet));
        // A release that lacks its archive is a real problem, and so is having no internet.
        let (release, _) = made("0.2.0", INSTALLER);
        assert!(updates(dir.path(), vec![release, vec![]]).update_now().is_err());
        let error = updates(dir.path(), vec![]).update_now().unwrap_err();
        assert!(error.contains("internet connection") && !error.contains("curl"), "{error}");
    }

    #[test]
    fn a_version_that_never_works_is_given_up() {
        let dir = tempfile::tempdir().unwrap();
        for time in 0..4 {
            let (release, archive) = made("0.2.0", INSTALLER);
            // Each time the service starts anew, still the old version.
            let updates = updates(dir.path(), vec![release, archive]);
            assert_eq!(updates.status(true).state == GuardState::Paused, time == 3);
            let expected = if time < 3 { Found::Installing("0.2.0".into()) } else { Found::NothingNewer };
            assert_eq!(updates.update(), Ok(expected), "{time}");
        }
        let (release, archive) = made("0.2.0", INSTALLER);
        assert_eq!(updates(dir.path(), vec![release, archive]).update_now(), Ok(Found::Installing("0.2.0".into())));
        let (release, archive) = made("0.3.0", INSTALLER);
        assert_eq!(updates(dir.path(), vec![release, archive]).update(), Ok(Found::Installing("0.3.0".into())));
    }

    #[test]
    fn the_projects_own_key_is_valid() {
        assert!(parse_key(PUBLIC_KEY).is_some());
        assert!(LINK.trim().starts_with("https://") && LINK.trim().ends_with('/'));
    }
}
