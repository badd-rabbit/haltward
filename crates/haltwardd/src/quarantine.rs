//! Holds dangerous files where only root can reach them.
//!
//! Users control the folders these files come from, and the service runs as root. So paths are walked
//! without following links, and files are moved by folder handle and then confirmed to be the right file.

use haltward_ipc::Held;
use rustix::fs::{AtFlags, FileType, Gid, Mode, OFlags, RenameFlags, Stat, Uid};
use rustix::io::Errno;
use sha2::{Digest, Sha256};
use std::ffi::OsStr;
use std::fs::{self, DirBuilder, File};
use std::io::{self, Read, Seek, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Component, Path, PathBuf};

const PAYLOAD: &str = "payload";
const RECORD: &str = "record.json";

#[derive(Debug, thiserror::Error)]
pub enum QuarantineError {
    #[error("the file changed after it was checked")]
    Changed,
    #[error("nothing in quarantine has that number")]
    Unknown,
    #[error("only the owner of this file can do that")]
    NotYours,
    #[error("another file is now in its old place")]
    Occupied,
    #[error("its old folder is no longer there")]
    NoFolder,
    #[error("{0}")]
    System(#[from] io::Error),
}

impl From<Errno> for QuarantineError {
    fn from(error: Errno) -> Self {
        Self::System(error.into())
    }
}

pub struct Quarantine {
    folder: PathBuf,
}

impl Quarantine {
    pub fn open(folder: &Path) -> io::Result<Self> {
        DirBuilder::new().recursive(true).mode(0o700).create(folder)?;
        Ok(Self { folder: folder.canonicalize()? })
    }

    pub fn folder(&self) -> &Path {
        &self.folder
    }

    /// Moves a file into quarantine if it still has the fingerprint that was judged dangerous.
    pub fn hold(&self, path: &Path, fingerprint: &str, summary: &str) -> Result<Held, QuarantineError> {
        let parent = path.parent().ok_or(QuarantineError::NoFolder)?.canonicalize()?;
        let name = path.file_name().ok_or(QuarantineError::NoFolder)?;
        let from = open_folder(&parent)?;
        let mut file = open_file(&from, name)?;
        let info = rustix::fs::fstat(&file)?;
        if fingerprint_of(&mut file)? != fingerprint {
            return Err(QuarantineError::Changed);
        }

        let (id, item) = self.new_item(fingerprint)?;
        let held = Held {
            id,
            time: crate::now(),
            original: parent.join(name),
            fingerprint: fingerprint.into(),
            summary: summary.into(),
            user: info.st_uid,
            group: info.st_gid,
            mode: u32::from(info.st_mode) & 0o777,
            helper: false,
        };
        let moved = self.write_record(&item, &held).and_then(|()| take(&from, name, &mut file, &info, &item));
        if let Err(error) = moved {
            let _ = fs::remove_dir_all(&item);
            return Err(error);
        }
        Ok(held)
    }

    /// Keeps a copy of a file that a helper opened, if it still has the fingerprint that was judged dangerous.
    /// The helper then deletes the original. `user` is who the helper belongs to, not what it claims.
    pub fn hold_copy(
        &self,
        file: &File,
        original: &Path,
        fingerprint: &str,
        summary: &str,
        user: u32,
    ) -> Result<Held, QuarantineError> {
        let info = rustix::fs::fstat(file)?;
        let (id, item) = self.new_item(fingerprint)?;
        let held = Held {
            id,
            time: crate::now(),
            original: original.into(),
            fingerprint: fingerprint.into(),
            summary: summary.into(),
            user,
            group: info.st_gid,
            mode: u32::from(info.st_mode) & 0o777,
            helper: true,
        };
        let copy = || {
            self.write_record(&item, &held)?;
            let mut from = file.try_clone()?;
            from.rewind()?;
            let mut copy = File::create_new(item.join(PAYLOAD))?;
            // A file that keeps growing must not fill the disk. The check below notices it.
            io::copy(&mut from.take(info.st_size.unsigned_abs() + 1), &mut copy)?;
            copy.sync_all()?;
            rustix::fs::fchmod(&copy, Mode::RUSR)?;
            // The file can change while it is copied, so judge the copy.
            if fingerprint_of(&mut File::open(item.join(PAYLOAD))?)? != fingerprint {
                return Err(QuarantineError::Changed);
            }
            Ok(())
        };
        if let Err(error) = copy() {
            let _ = fs::remove_dir_all(&item);
            return Err(error);
        }
        Ok(held)
    }

    /// The record and content of a file that only its owner's helper can put back.
    pub fn open_copy(&self, id: &str) -> Option<(Held, File)> {
        let (item, held) = self.find(id, 0).ok()?;
        Some((held, File::open(item.join(PAYLOAD)).ok()?)).filter(|(held, _)| held.helper)
    }

    /// Everything this user may see. Root sees all.
    pub fn list(&self, user: u32) -> Vec<Held> {
        let Ok(entries) = fs::read_dir(&self.folder) else { return vec![] };
        let mut held: Vec<Held> = entries
            .flatten()
            .filter(|e| e.path().join(PAYLOAD).exists())
            .filter_map(|e| read_record(&e.path()))
            .filter(|h| user == 0 || h.user == user)
            .collect();
        held.sort_by(|a, b| b.time.cmp(&a.time).then_with(|| b.id.cmp(&a.id)));
        held
    }

    /// Puts a file back exactly where it was. Never replaces a file that is there now.
    pub fn restore(&self, id: &str, user: u32) -> Result<Held, QuarantineError> {
        let (item, held) = self.find(id, user)?;
        let parent = held.original.parent().ok_or(QuarantineError::NoFolder)?;
        let name = held.original.file_name().ok_or(QuarantineError::NoFolder)?;
        let to = open_folder(parent).map_err(|_| QuarantineError::NoFolder)?;
        let from = open_folder(&item)?;
        let mut file = open_file(&from, OsStr::new(PAYLOAD))?;
        let mode = Mode::from_raw_mode(held.mode as u16 & 0o777);

        match rustix::fs::renameat_with(&from, PAYLOAD, &to, name, RenameFlags::NOREPLACE) {
            Ok(()) => give_back(&file, &held, mode)?,
            Err(Errno::EXIST) => return Err(QuarantineError::Occupied),
            Err(Errno::XDEV) => {
                let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
                let mut copy = match rustix::fs::openat(&to, name, flags, Mode::RUSR | Mode::WUSR) {
                    Ok(fd) => File::from(fd),
                    Err(Errno::EXIST) => return Err(QuarantineError::Occupied),
                    Err(error) => return Err(error.into()),
                };
                io::copy(&mut file, &mut copy)?;
                give_back(&copy, &held, mode)?;
                copy.sync_all()?;
            }
            Err(error) => return Err(error.into()),
        }
        fs::remove_dir_all(&item)?;
        Ok(held)
    }

    pub fn delete(&self, id: &str, user: u32) -> Result<Held, QuarantineError> {
        let (item, held) = self.find(id, user)?;
        fs::remove_dir_all(item)?;
        Ok(held)
    }

    fn find(&self, id: &str, user: u32) -> Result<(PathBuf, Held), QuarantineError> {
        // The number arrives from outside, so it must not be able to name another folder.
        if id.is_empty() || !id.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
            return Err(QuarantineError::Unknown);
        }
        let item = self.folder.join(id);
        let held = read_record(&item).ok_or(QuarantineError::Unknown)?;
        if user != 0 && held.user != user {
            return Err(QuarantineError::NotYours);
        }
        Ok((item, held))
    }

    fn new_item(&self, fingerprint: &str) -> Result<(String, PathBuf), QuarantineError> {
        let short = fingerprint.get(..8).ok_or(QuarantineError::Changed)?;
        for attempt in 0..1000 {
            let id = format!("{:x}-{short}-{attempt:x}", crate::now());
            let item = self.folder.join(&id);
            match DirBuilder::new().mode(0o700).create(&item) {
                Ok(()) => return Ok((id, item)),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.into()),
            }
        }
        Err(io::Error::from(io::ErrorKind::AlreadyExists).into())
    }

    /// Written before the file moves, so a crash can never leave a file nobody can trace.
    #[allow(clippy::unused_self)]
    fn write_record(&self, item: &Path, held: &Held) -> Result<(), QuarantineError> {
        let mut record = File::create(item.join(RECORD))?;
        record.write_all(&serde_json::to_vec(held).map_err(io::Error::from)?)?;
        record.sync_all()?;
        Ok(())
    }
}

fn read_record(item: &Path) -> Option<Held> {
    serde_json::from_slice(&fs::read(item.join(RECORD)).ok()?).ok()
}

fn take(from: &OwnedFd, name: &OsStr, file: &mut File, info: &Stat, item: &Path) -> Result<(), QuarantineError> {
    let to = open_folder(item)?;
    let same = |stat: &Stat| stat.st_ino == info.st_ino && stat.st_dev == info.st_dev;
    match rustix::fs::renameat(from, name, &to, PAYLOAD) {
        Ok(()) => {
            if !same(&rustix::fs::statat(&to, PAYLOAD, AtFlags::SYMLINK_NOFOLLOW)?) {
                // Someone swapped the file in between. Put theirs back untouched.
                rustix::fs::renameat_with(&to, PAYLOAD, from, name, RenameFlags::NOREPLACE)?;
                return Err(QuarantineError::Changed);
            }
        }
        Err(Errno::XDEV) => {
            let mut copy = File::create_new(item.join(PAYLOAD))?;
            file.rewind()?;
            io::copy(file, &mut copy)?;
            copy.sync_all()?;
            if !same(&rustix::fs::statat(from, name, AtFlags::SYMLINK_NOFOLLOW)?) {
                return Err(QuarantineError::Changed);
            }
            rustix::fs::unlinkat(from, name, AtFlags::empty())?;
            *file = copy;
        }
        Err(error) => return Err(error.into()),
    }
    // Also reaches any other name (hard link) for the same file. The folder is what really keeps it safe.
    let _ = rustix::fs::fchmod(&*file, Mode::RUSR);
    if rustix::process::geteuid().is_root() {
        let _ = rustix::fs::fchown(&*file, Some(Uid::ROOT), Some(Gid::ROOT));
    }
    Ok(())
}

fn give_back(file: &File, held: &Held, mode: Mode) -> Result<(), QuarantineError> {
    if rustix::process::geteuid().is_root() {
        rustix::fs::fchown(file, Some(Uid::from_raw(held.user)), Some(Gid::from_raw(held.group)))?;
    }
    rustix::fs::fchmod(file, mode)?;
    Ok(())
}

/// Opens a folder one step at a time, refusing links at every step.
pub fn open_folder(path: &Path) -> Result<OwnedFd, QuarantineError> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut folder = rustix::fs::open("/", flags, Mode::empty())?;
    for part in path.components() {
        match part {
            Component::RootDir => {}
            Component::Normal(name) => folder = rustix::fs::openat(&folder, name, flags, Mode::empty())?,
            _ => return Err(QuarantineError::NoFolder),
        }
    }
    Ok(folder)
}

/// Opens an ordinary file by its full path, refusing links at every step like `open_folder`, but in one call.
pub fn open_path(path: &Path) -> Result<File, QuarantineError> {
    let file = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW_ANY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    ordinary(file)
}

/// Opens an ordinary file. `NONBLOCK` keeps a named pipe from hanging the service.
pub fn open_file(folder: &OwnedFd, name: &OsStr) -> Result<File, QuarantineError> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    ordinary(rustix::fs::openat(folder, name, flags, Mode::empty())?)
}

fn ordinary(file: OwnedFd) -> Result<File, QuarantineError> {
    if FileType::from_raw_mode(rustix::fs::fstat(&file)?.st_mode) != FileType::RegularFile {
        return Err(QuarantineError::Changed);
    }
    Ok(File::from(file))
}

fn fingerprint_of(file: &mut File) -> io::Result<String> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0; 256 * 1024];
    loop {
        match file.read(&mut buffer)? {
            0 => break,
            n => hasher.update(&buffer[..n]),
        }
    }
    Ok(hasher.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_ordinary_files_without_links_on_the_way_are_opened() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        fs::create_dir(root.join("folder")).unwrap();
        fs::write(root.join("folder/file"), "x").unwrap();
        std::os::unix::fs::symlink(root.join("folder"), root.join("linked")).unwrap();
        std::os::unix::fs::symlink(root.join("folder/file"), root.join("link")).unwrap();
        assert!(std::process::Command::new("/usr/bin/mkfifo").arg(root.join("pipe")).status().unwrap().success());
        assert!(open_path(&root.join("folder/file")).is_ok());
        for refused in ["linked/file", "link", "folder", "pipe", "missing"] {
            assert!(open_path(&root.join(refused)).is_err(), "{refused}");
        }
    }
    use std::os::unix::fs::{PermissionsExt, symlink};

    struct Setup {
        dir: tempfile::TempDir,
        quarantine: Quarantine,
        file: PathBuf,
        user: u32,
    }
    fn setup() -> Setup {
        let dir = tempfile::tempdir().unwrap();
        let quarantine = Quarantine::open(&dir.path().join("q")).unwrap();
        fs::create_dir(dir.path().join("in")).unwrap();
        let file = dir.path().join("in/bad.sh");
        fs::write(&file, "bad").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o755)).unwrap();
        Setup { dir, quarantine, file, user: rustix::process::geteuid().as_raw() }
    }
    fn hash(text: &str) -> String {
        Sha256::digest(text).iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn a_file_can_be_held_and_put_back_unchanged() {
        let s = setup();
        let held = s.quarantine.hold(&s.file, &hash("bad"), "why").unwrap();
        assert!(!s.file.exists());
        let payload = s.quarantine.folder().join(&held.id).join(PAYLOAD);
        assert_eq!(fs::metadata(payload).unwrap().permissions().mode() & 0o777, 0o400);
        assert_eq!(s.quarantine.list(s.user), std::slice::from_ref(&held));
        s.quarantine.restore(&held.id, s.user).unwrap();
        assert_eq!(fs::read_to_string(&s.file).unwrap(), "bad");
        assert_eq!(fs::metadata(&s.file).unwrap().permissions().mode() & 0o777, 0o755);
        assert!(s.quarantine.list(0).is_empty());
    }

    #[test]
    fn a_changed_or_swapped_file_is_left_alone() {
        let s = setup();
        assert!(matches!(s.quarantine.hold(&s.file, &hash("other"), ""), Err(QuarantineError::Changed)));
        assert!(s.file.exists());
        let secret = s.dir.path().join("secret");
        fs::write(&secret, "bad").unwrap();
        fs::remove_file(&s.file).unwrap();
        symlink(&secret, &s.file).unwrap();
        assert!(s.quarantine.hold(&s.file, &hash("bad"), "").is_err());
        assert!(secret.exists(), "a link must not lead to another file");
        assert_eq!(fs::read_dir(s.quarantine.folder()).unwrap().count(), 0, "a failed hold leaves nothing behind");
    }

    #[test]
    fn restore_refuses_new_files_links_and_other_people() {
        let s = setup();
        let held = s.quarantine.hold(&s.file, &hash("bad"), "").unwrap();
        fs::write(&s.file, "new").unwrap();
        assert!(matches!(s.quarantine.restore(&held.id, s.user), Err(QuarantineError::Occupied)));
        assert_eq!(fs::read_to_string(&s.file).unwrap(), "new");
        assert!(matches!(s.quarantine.restore(&held.id, s.user + 1), Err(QuarantineError::NotYours)));
        assert!(matches!(s.quarantine.delete(&held.id, s.user + 1), Err(QuarantineError::NotYours)));
        assert!(s.quarantine.list(s.user + 1).is_empty());

        let folder = s.dir.path().join("in");
        fs::remove_dir_all(&folder).unwrap();
        assert!(matches!(s.quarantine.restore(&held.id, s.user), Err(QuarantineError::NoFolder)));
        let elsewhere = s.dir.path().join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        symlink(&elsewhere, &folder).unwrap();
        assert!(matches!(s.quarantine.restore(&held.id, s.user), Err(QuarantineError::NoFolder)));
        assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 0);

        s.quarantine.delete(&held.id, s.user).unwrap();
        for id in [held.id.as_str(), "", "..", "../in", "/"] {
            assert!(matches!(s.quarantine.delete(id, 0), Err(QuarantineError::Unknown)), "{id}");
        }
    }
}
