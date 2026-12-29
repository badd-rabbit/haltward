//! Remembers which files passed, so nothing is read twice without a reason. A restart, or a threat list with only
//! new fingerprints, then costs almost nothing.
//!
//! Kept where only the administrator can write. Otherwise malware could add itself.

use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io;
use std::path::Path;

/// Two halves of this many files take about 25 MB when full.
const HALF: usize = 300_000;
const ENTRY: usize = 24;

/// Stands for one file in one state. Any change to the file gives another key, because programs cannot choose
/// the time of the last change.
///
/// Windows shows that time only to programs with unsafe code. The times it does show can be set by anyone, so there
/// the guard never trusts a key for a file that was just written. See `Folders::next`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Key([u8; 16]);

impl Key {
    pub fn of(file: &File) -> io::Result<Self> {
        let mut hash = Sha256::new();
        for number in Self::facts(file)? {
            hash.update(number.to_le_bytes());
        }
        let hash = hash.finalize();
        Ok(Self(std::array::from_fn(|at| hash[at])))
    }

    #[cfg(unix)]
    fn facts(file: &File) -> io::Result<[u64; 5]> {
        use std::os::unix::fs::MetadataExt;
        let info = file.metadata()?;
        Ok([info.dev(), info.ino(), info.size(), info.ctime().cast_unsigned(), info.ctime_nsec().cast_unsigned()])
    }

    #[cfg(windows)]
    fn facts(file: &File) -> io::Result<[u64; 5]> {
        let info = winapi_util::file::information(file)?;
        let time = |time: Option<u64>| time.unwrap_or(0);
        let (written, created) = (time(info.last_write_time()), time(info.creation_time()));
        Ok([info.volume_serial_number(), info.file_index(), info.file_size(), written, created])
    }
}

#[derive(Default)]
pub struct Seen {
    /// The rules these files passed.
    rules: [u8; 32],
    /// The start of each file's fingerprint. When `recent` is full it becomes `older`, which drops files that
    /// changed or went away.
    recent: HashMap<Key, u64>,
    older: HashMap<Key, u64>,
    is_changed: bool,
}

impl Seen {
    pub fn open(path: &Path) -> Self {
        let mut seen = Self::default();
        let Ok(bytes) = fs::read(path) else { return seen };
        let Some((rules, entries)) = bytes.split_first_chunk::<32>() else { return seen };
        // A damaged file only means checking again.
        let (entries, []) = entries.as_chunks::<ENTRY>() else { return seen };
        if entries.len() > 2 * HALF {
            return seen;
        }
        seen.rules = *rules;
        let split = |entry: &[u8; ENTRY]| {
            let start = u64::from_le_bytes(std::array::from_fn(|at| entry[16 + at]));
            (Key(std::array::from_fn(|at| entry[at])), start)
        };
        seen.older = entries.iter().map(split).collect();
        seen
    }

    /// The start of the fingerprint of a file that passed the same rules in this state.
    pub fn find(&mut self, rules: &[u8; 32], key: Key) -> Option<u64> {
        if self.rules != *rules {
            return None;
        }
        if let Some(start) = self.recent.get(&key) {
            return Some(*start);
        }
        let start = self.older.remove(&key)?;
        self.insert(key, start);
        Some(start)
    }

    pub fn add(&mut self, rules: &[u8; 32], key: Key, start: u64) {
        if self.rules != *rules {
            *self = Self { rules: *rules, ..Self::default() };
        }
        self.is_changed = true;
        self.insert(key, start);
    }

    fn insert(&mut self, key: Key, start: u64) {
        if self.recent.len() >= HALF {
            self.older = std::mem::take(&mut self.recent);
        }
        self.recent.insert(key, start);
    }

    /// What to save, if anything is new since the last time.
    pub fn take_changes(&mut self) -> Option<Vec<u8>> {
        if !std::mem::take(&mut self.is_changed) {
            return None;
        }
        let mut bytes = Vec::with_capacity(32 + (self.recent.len() + self.older.len()) * ENTRY);
        bytes.extend(self.rules);
        for (key, start) in self.older.iter().chain(&self.recent) {
            bytes.extend(key.0);
            bytes.extend(start.to_le_bytes());
        }
        Some(bytes)
    }
}

pub fn save(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let fresh = path.with_extension("new");
    fs::write(&fresh, bytes)?;
    fs::rename(fresh, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_same_file_under_the_same_rules_is_known_after_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let (file, store) = (dir.path().join("file"), dir.path().join("seen"));
        fs::write(&file, "a").unwrap();
        let key = || Key::of(&File::open(&file).unwrap()).unwrap();
        let (before, rules) = (key(), [1; 32]);
        let mut seen = Seen::open(&store);
        assert_eq!(seen.find(&rules, before), None);
        seen.add(&rules, before, 7);
        save(&store, &seen.take_changes().unwrap()).unwrap();
        assert!(seen.take_changes().is_none());

        let mut seen = Seen::open(&store);
        assert_eq!(seen.find(&rules, key()), Some(7));
        assert_eq!(seen.find(&[2; 32], key()), None);
        // Same size, and an old date put back.
        #[cfg(unix)]
        {
            let date = fs::metadata(&file).unwrap().modified().unwrap();
            fs::write(&file, "b").unwrap();
            fs::File::options().write(true).open(&file).unwrap().set_modified(date).unwrap();
            assert_eq!(seen.find(&rules, key()), None);
        }
        // Other rules start over.
        seen.add(&[2; 32], before, 7);
        assert_eq!(seen.find(&rules, before), None);

        for damage in [&b"short"[..], &[0; 40]] {
            fs::write(&store, damage).unwrap();
            assert_eq!(Seen::open(&store).find(&[0; 32], before), None);
        }
    }
}
