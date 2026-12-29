//! Moving files into quarantine and back on Windows.
//!
//! People control the folders these files come from, and the service may do anything. So paths are walked one step
//! at a time without following links. What was read through a handle is deleted through that same handle, so nobody
//! can swap the file in between.

use super::{PAYLOAD, Quarantine, QuarantineError};
use fs_at::OpenOptions;
use fs_at::os::windows::{FileExt, OpenOptionsExt};
use haltward_ipc::Held;
use sha2::{Digest, Sha256};
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Read, Seek, Write};
use std::os::windows::fs::OpenOptionsExt as _;
use std::path::{Component, Path, Prefix};
use std::time::Duration;

const READ: u32 = 0x0012_0089;
const DELETE: u32 = 0x0001_0000;
const ORDINARY_FILE: u32 = 0x40;
const LINK_ITSELF: u32 = 0x0020_0000;
/// Each byte is stored changed. So nobody can run the file by accident, and another antivirus program does not
/// take it away before its owner has decided.
const DISGUISE: u8 = 0xA5;

impl Quarantine {
    /// Moves a file into quarantine if it still has the fingerprint that was judged dangerous.
    pub fn hold(&self, path: &Path, fingerprint: &str, summary: &str) -> Result<Held, QuarantineError> {
        let path = crate::files::real(path).ok_or(QuarantineError::NoFolder)?;
        let name = path.file_name().ok_or(QuarantineError::NoFolder)?;
        let folder = open_folder(path.parent().ok_or(QuarantineError::NoFolder)?)?;
        let mut file = open_in(&folder, name, READ | DELETE)?;
        let (id, item) = self.new_item(fingerprint)?;
        let held = Held {
            id,
            time: crate::now(),
            original: path.clone(),
            fingerprint: fingerprint.into(),
            summary: summary.into(),
            user: crate::service::person(None),
            group: 0,
            mode: 0,
            helper: false,
        };
        let moved = self.write_record(&item, &held).and_then(|()| {
            let mut copy = File::create_new(item.join(PAYLOAD))?;
            if disguise(&mut file, &mut copy)?.0 != fingerprint {
                return Err(QuarantineError::Changed);
            }
            copy.sync_all()?;
            delete(file, &path)
        });
        if let Err(error) = moved {
            let _ = fs::remove_dir_all(&item);
            return Err(error);
        }
        Ok(held)
    }

    /// Puts a file back exactly where it was. Never replaces a file that is there now.
    pub fn restore(&self, id: &str, user: u32) -> Result<Held, QuarantineError> {
        let (item, held) = self.find(id, user)?;
        let name = held.original.file_name().ok_or(QuarantineError::NoFolder)?;
        let parent = held.original.parent().ok_or(QuarantineError::NoFolder)?;
        let folder = open_folder(parent).map_err(|_| QuarantineError::NoFolder)?;
        let mut kept = File::open(item.join(PAYLOAD))?;

        let mut options = OpenOptions::default();
        options.create_new(true).follow(false).desired_access(READ | WRITE | DELETE);
        let mut file = options.open_at(&folder, Path::new(name)).map_err(|error| match error.kind() {
            io::ErrorKind::AlreadyExists => QuarantineError::Occupied,
            _ => error.into(),
        })?;
        let written = disguise(&mut kept, &mut file).and_then(|(_, plain)| {
            file.sync_all()?;
            if plain == held.fingerprint { Ok(()) } else { Err(io::Error::other("the copy in quarantine is damaged")) }
        });
        if let Err(error) = written {
            let _ = file.delete_by_handle();
            return Err(error.into());
        }
        // Windows warns before it opens files with this mark, as it does for any download.
        let mut mark = name.to_owned();
        mark.push(":Zone.Identifier");
        let mut options = OpenOptions::default();
        options.create(true).follow(false).desired_access(WRITE);
        let _ =
            options.open_at(&folder, Path::new(&mark)).and_then(|mut m| m.write_all(b"[ZoneTransfer]\r\nZoneId=3\r\n"));
        drop(kept);
        fs::remove_dir_all(&item)?;
        Ok(held)
    }
}

const WRITE: u32 = 0x0012_0116;

/// Copies everything, changing each byte. The same again gives the original back.
/// Returns the fingerprints of what was read and of what was written.
fn disguise(from: &mut File, to: &mut File) -> io::Result<(String, String)> {
    from.rewind()?;
    let (mut read, mut written) = (Sha256::new(), Sha256::new());
    let mut buffer = vec![0; 1024 * 1024];
    loop {
        let size = from.read(&mut buffer)?;
        if size == 0 {
            break;
        }
        read.update(&buffer[..size]);
        buffer[..size].iter_mut().for_each(|byte| *byte ^= DISGUISE);
        written.update(&buffer[..size]);
        to.write_all(&buffer[..size])?;
    }
    let text = |hash: Sha256| hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
    Ok((text(read), text(written)))
}

/// Windows does not delete the file of a running program. This file is known to be dangerous, so end the program.
fn delete(mut file: File, path: &Path) -> Result<(), QuarantineError> {
    let mut error = None;
    for attempt in 0..5 {
        match file.delete_by_handle() {
            Ok(()) => return Ok(()),
            Err((same, why)) => {
                file = same;
                error = Some(why);
            }
        }
        if attempt == 0 {
            haltward_platform::stop_running_from(path);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err(error.unwrap_or_else(|| io::ErrorKind::PermissionDenied.into()).into())
}

/// Opens a folder one step at a time, refusing links at every step. Only drives with a letter count, because
/// another computer on the network could change the way meanwhile.
fn open_folder(path: &Path) -> Result<File, QuarantineError> {
    const FOLDERS_TOO: u32 = 0x0200_0000;
    let mut parts = path.components();
    let Some(Component::Prefix(prefix)) = parts.next() else { return Err(QuarantineError::NoFolder) };
    let (Prefix::Disk(letter) | Prefix::VerbatimDisk(letter)) = prefix.kind() else {
        return Err(QuarantineError::NoFolder);
    };
    let drive = format!("{}:\\", char::from(letter));
    let mut folder = fs::OpenOptions::new().read(true).custom_flags(FOLDERS_TOO).open(drive)?;
    for part in parts {
        match part {
            Component::RootDir => {}
            Component::Normal(name) => {
                folder = OpenOptions::default().read(true).follow(false).open_dir_at(&folder, Path::new(name))?;
            }
            _ => return Err(QuarantineError::NoFolder),
        }
    }
    Ok(folder)
}

/// Opens an ordinary file by its full path, refusing links at every step.
pub fn open_path(path: &Path) -> Result<File, QuarantineError> {
    let folder = open_folder(path.parent().ok_or(QuarantineError::NoFolder)?)?;
    open_in(&folder, path.file_name().ok_or(QuarantineError::NoFolder)?, READ)
}

fn open_in(folder: &File, name: &OsStr, rights: u32) -> Result<File, QuarantineError> {
    /// Another program has it open and does not share it.
    const IN_USE: i32 = 32;
    let mut options = OpenOptions::default();
    options.follow(false).desired_access(rights).create_options(ORDINARY_FILE | LINK_ITSELF);
    for _ in 0..5 {
        match options.open_at(folder, Path::new(name)) {
            Err(error) if error.raw_os_error() == Some(IN_USE) => std::thread::sleep(Duration::from_millis(100)),
            result => {
                let file = result?;
                return if file.metadata()?.is_file() { Ok(file) } else { Err(QuarantineError::Changed) };
            }
        }
    }
    Err(io::Error::from_raw_os_error(IN_USE).into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::process::Command;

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
        let file = dir.path().join("in/bad.txt");
        fs::write(&file, "bad").unwrap();
        Setup { dir, quarantine, file, user: crate::service::person(None) }
    }
    fn hash(text: &str) -> String {
        Sha256::digest(text).iter().map(|b| format!("{b:02x}")).collect()
    }
    /// A link to a folder that needs no rights.
    fn junction(link: &Path, to: &Path) {
        let done = Command::new("cmd").args(["/d", "/c", "mklink", "/J"]).arg(link).arg(to).output().unwrap();
        assert!(done.status.success(), "{done:?}");
    }

    #[test]
    fn a_file_can_be_held_and_put_back_unchanged() {
        let s = setup();
        let held = s.quarantine.hold(&s.file, &hash("bad"), "why").unwrap();
        assert!(!s.file.exists());
        assert!(!held.original.to_string_lossy().starts_with(r"\\?\"), "{held:?}");
        let payload = s.quarantine.folder().join(&held.id).join(PAYLOAD);
        assert_ne!(fs::read(payload).unwrap(), b"bad", "the file could be run from quarantine");
        assert_eq!(s.quarantine.list(0), std::slice::from_ref(&held));
        s.quarantine.restore(&held.id, 0).unwrap();
        assert_eq!(fs::read_to_string(&s.file).unwrap(), "bad");
        let mark = format!("{}:Zone.Identifier", s.file.display());
        assert!(fs::read_to_string(mark).unwrap().contains("ZoneId=3"));
        assert!(s.quarantine.list(0).is_empty());
    }

    #[test]
    fn a_changed_or_linked_file_is_left_alone() {
        let s = setup();
        assert!(matches!(s.quarantine.hold(&s.file, &hash("other"), ""), Err(QuarantineError::Changed)));
        assert!(s.file.exists());
        assert_eq!(fs::read_dir(s.quarantine.folder()).unwrap().count(), 0, "a failed hold leaves nothing behind");
        let linked = s.dir.path().join("linked");
        junction(&linked, s.file.parent().unwrap());
        assert!(open_path(&s.file).is_ok());
        for refused in ["linked/bad.txt", "in", "missing"] {
            assert!(open_path(&s.dir.path().join(refused)).is_err(), "{refused}");
        }
    }

    #[test]
    fn restore_refuses_new_files_links_and_other_people() {
        let s = setup();
        let held = s.quarantine.hold(&s.file, &hash("bad"), "").unwrap();
        fs::write(&s.file, "new").unwrap();
        assert!(matches!(s.quarantine.restore(&held.id, 0), Err(QuarantineError::Occupied)));
        assert_eq!(fs::read_to_string(&s.file).unwrap(), "new");
        let stranger = s.user.wrapping_add(1).max(1);
        assert!(matches!(s.quarantine.restore(&held.id, stranger), Err(QuarantineError::NotYours)));
        assert!(matches!(s.quarantine.delete(&held.id, stranger), Err(QuarantineError::NotYours)));
        assert!(s.quarantine.list(stranger).is_empty());

        let folder = s.dir.path().join("in");
        fs::remove_dir_all(&folder).unwrap();
        assert!(matches!(s.quarantine.restore(&held.id, 0), Err(QuarantineError::NoFolder)));
        let elsewhere = s.dir.path().join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        junction(&folder, &elsewhere);
        assert!(matches!(s.quarantine.restore(&held.id, 0), Err(QuarantineError::NoFolder)));
        assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 0);

        s.quarantine.delete(&held.id, 0).unwrap();
        for id in [held.id.as_str(), "", "..", "../in", r"..\in", "C:"] {
            assert!(matches!(s.quarantine.delete(id, 0), Err(QuarantineError::Unknown)), "{id}");
        }
    }

    #[test]
    fn a_running_program_ends_before_its_file_is_taken() {
        let s = setup();
        let windows = std::env::var("SystemRoot").unwrap();
        let program = s.dir.path().join("in/harmless.exe");
        fs::copy(format!(r"{windows}\System32\PING.EXE"), &program).unwrap();
        let bytes = fs::read(&program).unwrap();
        let fingerprint: String = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
        let quiet = std::process::Stdio::null();
        let mut running = Command::new(&program).args(["-n", "30", "127.0.0.1"]).stdout(quiet).spawn().unwrap();
        std::thread::sleep(Duration::from_millis(300));
        s.quarantine.hold(&program, &fingerprint, "").unwrap();
        assert!(!program.exists());
        running.wait().unwrap();
    }
}
