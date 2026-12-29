//! Holds dangerous files where only the administrator can reach them.

use haltward_ipc::Held;
use std::fs::{self, DirBuilder, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

#[cfg(unix)]
#[path = "quarantine_unix.rs"]
mod moving;
#[cfg(windows)]
#[path = "quarantine_windows.rs"]
mod moving;

pub use moving::*;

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

pub struct Quarantine {
    folder: PathBuf,
}

impl Quarantine {
    pub fn open(folder: &Path) -> io::Result<Self> {
        private_folder().recursive(true).create(folder)?;
        Ok(Self { folder: crate::files::resolved(folder)? })
    }

    pub fn folder(&self) -> &Path {
        &self.folder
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
            match private_folder().create(&item) {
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

/// On Windows the folder above decides who may look inside.
pub fn private_folder() -> DirBuilder {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut folder = DirBuilder::new();
        folder.mode(0o700);
        folder
    }
    #[cfg(windows)]
    DirBuilder::new()
}

fn read_record(item: &Path) -> Option<Held> {
    serde_json::from_slice(&fs::read(item.join(RECORD)).ok()?).ok()
}
