//! Watches folders and hands over each file once it has stopped changing.
//! On macOS this runs in two places: the guard watches shared folders, and the helper in each person's
//! account watches the folders that macOS keeps private.

use notify::event::ModifyKind;
use notify::{Config, EventKind, EventKindMask, RecommendedWatcher, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, Metadata};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::{Duration, Instant};

/// A download is written in many small steps. Wait for a pause before checking it.
const QUIET: Duration = Duration::from_millis(500);
/// Check a file that never stops changing after this long anyway.
const PATIENCE: Duration = Duration::from_secs(30);
const RECHECK: Duration = Duration::from_secs(30);
/// Files that were already there are checked in short bursts, so the computer stays quick.
const BURST: Duration = Duration::from_millis(30);
/// After each burst, rest this many times as long as it took.
const REST: u32 = 9;
const LONGEST_REST: Duration = Duration::from_secs(30);
/// Enough for a very full Desktop, in about 50 MB.
const MOST_REMEMBERED: usize = 500_000;
const MOST_WAITING: usize = 10_000;

pub struct Folders {
    folders: Vec<PathBuf>,
    /// The quarantine, whose files are already dealt with.
    ignore: Option<PathBuf>,
    watcher: RecommendedWatcher,
    watched: HashSet<PathBuf>,
    changes: Receiver<notify::Result<notify::Event>>,
    waiting: HashMap<PathBuf, (Instant, Instant)>,
    /// Files that just arrived. They go before the backlog.
    fresh: VecDeque<PathBuf>,
    /// Files that were already there.
    backlog: VecDeque<PathBuf>,
    /// When the current burst of the backlog began.
    burst: Option<Instant>,
    rest_until: Instant,
    /// Files already checked, and how they looked then.
    checked: HashMap<Identity, Look>,
    looked: Option<Instant>,
    access: Access,
    /// The last file handed over was just written, so it has to be read whatever it looks like.
    must_read: bool,
}

/// Which file it is.
type Identity = (u64, u64);

/// Size and time of the last change of any kind. Programs cannot set that time themselves.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Look(u64, i64, i64);

#[cfg(unix)]
fn look_at(_: &Path, info: &Metadata) -> (Identity, Look) {
    use std::os::unix::fs::MetadataExt;
    ((info.dev(), info.ino()), Look(info.size(), info.ctime(), info.ctime_nsec()))
}

/// Without opening the file, Windows only tells its name and times that anyone can set. So this is only trusted
/// for files that nobody has reported as written.
#[cfg(windows)]
fn look_at(path: &Path, info: &Metadata) -> (Identity, Look) {
    use std::hash::{DefaultHasher, Hash, Hasher};
    use std::os::windows::fs::MetadataExt;
    let mut name = DefaultHasher::new();
    path.hash(&mut name);
    let look = Look(info.file_size(), info.last_write_time().cast_signed(), info.creation_time().cast_signed());
    ((name.finish(), 0), look)
}

/// Folders that can and cannot be seen.
#[derive(Default, Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Access {
    pub watching: Vec<PathBuf>,
    pub refused: Vec<PathBuf>,
}

impl Folders {
    pub fn new(folders: Vec<PathBuf>, ignore: Option<PathBuf>) -> notify::Result<Self> {
        let (sender, changes) = channel();
        // Linux watches each folder on its own, so a link to a large folder would use up what it allows. A file that
        // was only opened has not changed.
        let config = Config::default().with_follow_symlinks(false).with_event_kinds(EventKindMask::CORE);
        let tell = move |event| {
            let _ = sender.send(event);
        };
        let watcher = RecommendedWatcher::new(tell, config)?;
        Ok(Self {
            folders,
            ignore,
            watcher,
            watched: HashSet::new(),
            changes,
            waiting: HashMap::new(),
            fresh: VecDeque::new(),
            backlog: VecDeque::new(),
            burst: None,
            rest_until: Instant::now(),
            checked: HashMap::new(),
            looked: None,
            access: Access::default(),
            must_read: false,
        })
    }

    pub fn access(&self) -> &Access {
        &self.access
    }

    /// True if nothing remembered about the last file may be used.
    pub fn must_read(&self) -> bool {
        self.must_read
    }

    /// Follows people who sign in later, or who move their folders.
    #[cfg(windows)]
    pub fn replace(&mut self, folders: Vec<PathBuf>) {
        for gone in self.folders.iter().filter(|folder| !folders.contains(folder)) {
            if self.watched.remove(gone) {
                let _ = self.watcher.unwatch(gone);
            }
        }
        self.folders = folders;
    }

    /// Looks at every file again, for example because a new threat list may recognise more.
    pub fn check_again(&mut self) {
        self.checked.clear();
        self.look_everywhere();
    }

    /// Finds files that are new or changed since they were checked.
    fn look_everywhere(&mut self) {
        self.backlog = self.watched.iter().cloned().collect();
    }

    /// The next file to check, or nothing after a short wait.
    pub fn next(&mut self) -> Option<PathBuf> {
        loop {
            let (path, is_fresh) = if let Some(path) = self.fresh.pop_front() {
                (path, true)
            } else if self.may_do_backlog()
                && let Some(path) = self.backlog.pop_front()
            {
                (path, false)
            } else {
                break;
            };
            if self.ignore.as_ref().is_some_and(|ignore| path.starts_with(ignore)) {
                continue;
            }
            // Links are skipped: what they lead to is checked in its own place.
            let Ok(info) = fs::symlink_metadata(&path) else { continue };
            if info.is_dir() {
                let inside = fs::read_dir(&path).into_iter().flatten().flatten().map(|entry| entry.path());
                if is_fresh { self.fresh.extend(inside) } else { self.backlog.extend(inside) }
            } else if info.is_file() {
                let is_changed = self.is_changed(&path, &info);
                self.must_read = is_fresh && cfg!(windows);
                if is_changed || self.must_read {
                    return Some(path);
                }
            }
        }
        self.wait();
        None
    }

    /// Checking what was already there can take long, so it never takes more than its share of the processor.
    fn may_do_backlog(&mut self) -> bool {
        let now = Instant::now();
        if self.backlog.is_empty() || now < self.rest_until {
            self.burst = None;
            return false;
        }
        let worked = now - *self.burst.get_or_insert(now);
        if worked < BURST {
            return true;
        }
        self.burst = None;
        self.rest_until = now + (worked * REST).min(LONGEST_REST);
        false
    }

    /// True for a file that was not checked before in this state. Remembers it.
    fn is_changed(&mut self, path: &Path, info: &Metadata) -> bool {
        if self.checked.len() >= MOST_REMEMBERED {
            self.checked.clear();
        }
        let (identity, look) = look_at(path, info);
        self.checked.insert(identity, look) != Some(look)
    }

    fn wait(&mut self) {
        if self.looked.is_none_or(|when| when.elapsed() >= RECHECK) {
            self.look_at_folders();
        }
        let change = self.changes.recv_timeout(Duration::from_millis(100));
        if matches!(change, Err(RecvTimeoutError::Disconnected)) {
            // Cannot happen while the watcher is alive. Do not spin if it does.
            std::thread::sleep(Duration::from_millis(100));
        }
        if let Ok(Ok(event)) = change {
            if event.need_rescan() || self.waiting.len() > MOST_WAITING {
                // The system dropped some changes, so look at everything.
                self.waiting.clear();
                self.look_everywhere();
            } else if !matches!(event.kind, EventKind::Remove(_) | EventKind::Access(_)) {
                let now = Instant::now();
                // A new mark or date on a folder says nothing about the files inside. Those report themselves.
                let only_marks = matches!(event.kind, EventKind::Modify(ModifyKind::Metadata(_) | ModifyKind::Data(_)))
                    || (cfg!(windows) && matches!(event.kind, EventKind::Modify(ModifyKind::Any)));
                for path in event.paths.into_iter().filter(|path| !(only_marks && path.is_dir())) {
                    self.waiting.entry(path).and_modify(|(_, last)| *last = now).or_insert((now, now));
                }
            }
        }
        let fresh = &mut self.fresh;
        self.waiting.retain(|path, (first, last)| {
            let ready = last.elapsed() >= QUIET || first.elapsed() >= PATIENCE;
            if ready {
                fresh.push_back(path.clone());
            }
            !ready
        });
    }

    /// Starts watching any folder that has become available. On macOS this is where people are asked to allow it,
    /// and it waits for their answer.
    pub fn look_at_folders(&mut self) {
        self.looked = Some(Instant::now());
        let mut access = Access::default();
        for folder in &self.folders {
            match fs::read_dir(folder) {
                Ok(_) => {
                    if self.watched.contains(folder) || self.watcher.watch(folder, RecursiveMode::Recursive).is_ok() {
                        if self.watched.insert(folder.clone()) {
                            // Check what arrived while nobody was watching.
                            self.backlog.push_back(folder.clone());
                        }
                        access.watching.push(folder.clone());
                    } else {
                        access.refused.push(folder.clone());
                    }
                }
                Err(error) => {
                    if self.watched.remove(folder) {
                        let _ = self.watcher.unwatch(folder);
                    }
                    if error.kind() != std::io::ErrorKind::NotFound {
                        access.refused.push(folder.clone());
                    }
                }
            }
        }
        self.access = access;
    }
}

/// Names folders the way people know them.
#[cfg(target_os = "macos")]
pub fn names(folders: &[PathBuf]) -> String {
    let name =
        |path: &PathBuf| path.file_name().map_or_else(|| path.display().to_string(), |n| n.to_string_lossy().into());
    folders.iter().map(name).collect::<Vec<String>>().join(" and ")
}

/// The real location of a file, with links in its folder resolved. The file itself may be a link.
pub fn real(path: &Path) -> Option<PathBuf> {
    Some(resolved(path.parent()?).ok()?.join(path.file_name()?))
}

/// The full path of something that exists, with every link on the way resolved.
pub fn resolved(path: &Path) -> std::io::Result<PathBuf> {
    let path = path.canonicalize()?;
    // Windows adds a prefix that people never see and other programs do not always understand.
    #[cfg(windows)]
    if let Some(plain) = path.to_str().and_then(|path| path.strip_prefix(r"\\?\"))
        && plain.as_bytes().get(1) == Some(&b':')
    {
        return Ok(plain.into());
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Everything handed over within `limit`, pretending that each check takes `work`.
    fn found(folders: &mut Folders, limit: Duration, work: Duration) -> Vec<String> {
        let started = Instant::now();
        let mut found = vec![];
        while started.elapsed() < limit {
            if let Some(path) = folders.next() {
                std::thread::sleep(work);
                found.push(path.file_name().unwrap().to_string_lossy().into_owned());
            }
        }
        found.sort();
        found
    }

    #[test]
    fn files_are_checked_again_only_when_something_changed() {
        const WAIT: Duration = Duration::from_millis(1500);
        let dir = tempfile::tempdir().unwrap();
        let root = resolved(dir.path()).unwrap();
        let inside = root.join("inside");
        fs::create_dir(&inside).unwrap();
        fs::write(inside.join("a"), "a").unwrap();
        fs::write(root.join("b"), "b").unwrap();
        let mut folders = Folders::new(vec![root.clone()], None).unwrap();
        assert_eq!(found(&mut folders, WAIT, Duration::ZERO), ["a", "b"]);

        // The folder gets a new mark, and the system asks for a fresh look. Neither changes a file.
        #[cfg(target_os = "macos")]
        std::process::Command::new("/usr/bin/xattr").args(["-w", "test", "x"]).arg(&inside).status().unwrap();
        #[cfg(target_os = "linux")]
        fs::set_permissions(&inside, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        folders.look_everywhere();
        #[cfg(windows)]
        fs::File::create(inside.join("d")).and_then(|_| fs::remove_file(inside.join("d"))).unwrap();
        assert!(found(&mut folders, WAIT, Duration::ZERO).is_empty());

        // Same size and an old date, as malware might do. It is still noticed.
        let old = fs::metadata(root.join("b")).unwrap().modified().unwrap();
        fs::write(root.join("b"), "B").unwrap();
        fs::File::options().write(true).open(root.join("b")).unwrap().set_modified(old).unwrap();
        fs::write(inside.join("c"), "c").unwrap();
        assert_eq!(found(&mut folders, WAIT, Duration::ZERO), ["b", "c"]);

        // A new threat list.
        folders.check_again();
        assert_eq!(found(&mut folders, WAIT, Duration::ZERO), ["a", "b", "c"]);
    }

    #[cfg(unix)]
    #[test]
    fn links_to_other_folders_are_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let root = resolved(dir.path()).unwrap();
        let (watched, elsewhere) = (root.join("watched"), root.join("elsewhere"));
        fs::create_dir(&watched).unwrap();
        fs::create_dir(&elsewhere).unwrap();
        fs::write(elsewhere.join("old"), "x").unwrap();
        std::os::unix::fs::symlink(&elsewhere, watched.join("link")).unwrap();
        let mut folders = Folders::new(vec![watched.clone()], None).unwrap();
        assert!(found(&mut folders, Duration::from_secs(1), Duration::ZERO).is_empty());
        fs::write(elsewhere.join("new"), "x").unwrap();
        fs::create_dir(watched.join("inside")).unwrap();
        fs::write(watched.join("inside/new-inside"), "x").unwrap();
        assert_eq!(found(&mut folders, Duration::from_secs(2), Duration::ZERO), ["new-inside"]);
    }

    #[test]
    fn old_files_take_only_their_share_but_new_ones_go_first() {
        let dir = tempfile::tempdir().unwrap();
        let root = resolved(dir.path()).unwrap();
        for number in 0..200 {
            fs::write(root.join(format!("old{number}")), "x").unwrap();
        }
        let mut folders = Folders::new(vec![root.clone()], None).unwrap();
        // macOS can still report the files written just before. Those would count as new ones.
        folders.look_at_folders();
        std::thread::sleep(Duration::from_secs(1));
        while folders.changes.try_recv().is_ok() {}
        let slow = Duration::from_millis(50);
        // Without rest this would be about 40 files.
        let checked = found(&mut folders, Duration::from_secs(2), slow).len();
        assert!((2..=8).contains(&checked), "{checked}");
        fs::write(root.join("new"), "x").unwrap();
        assert!(found(&mut folders, Duration::from_secs(2), slow).contains(&"new".to_string()));
    }
}
