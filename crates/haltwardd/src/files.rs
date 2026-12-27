//! Watches folders and hands over each file once it has stopped changing.

use haltward_engine::{Engine, Report, ScanError};
use notify::{RecommendedWatcher, RecursiveMode, Watcher};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::{Duration, Instant};

/// A download is written in many small steps. Wait for a pause before checking it.
const QUIET: Duration = Duration::from_millis(500);
/// Check a file that never stops changing after this long anyway.
const PATIENCE: Duration = Duration::from_secs(30);
const RECHECK: Duration = Duration::from_secs(30);
/// Files that were already there are checked in short bursts, so the computer stays quick.
const BURST: Duration = Duration::from_millis(30);
const MOST_WAITING: usize = 10_000;

pub struct FileGuard {
    folders: Vec<PathBuf>,
    ignore: PathBuf,
    watcher: RecommendedWatcher,
    watched: HashSet<PathBuf>,
    changes: Receiver<notify::Result<notify::Event>>,
}

/// Folders the guard can and cannot see.
#[derive(Default, Clone, Debug, PartialEq, Eq)]
pub struct Access {
    pub watching: Vec<PathBuf>,
    pub refused: Vec<PathBuf>,
}

impl FileGuard {
    pub fn new(folders: Vec<PathBuf>, ignore: PathBuf) -> notify::Result<Self> {
        let (sender, changes) = channel();
        let watcher = notify::recommended_watcher(move |event| {
            let _ = sender.send(event);
        })?;
        Ok(Self { folders, ignore, watcher, watched: HashSet::new(), changes })
    }

    /// Runs until the service ends.
    pub fn run(
        mut self,
        engine: impl Fn() -> Arc<Engine>,
        mut on_access: impl FnMut(Access),
        mut on_file: impl FnMut(&Path, Result<Report, ScanError>),
    ) {
        let mut waiting: HashMap<PathBuf, (Instant, Instant)> = HashMap::new();
        let mut looked = Instant::now();
        // Check what arrived while the service was off.
        let mut backlog: VecDeque<PathBuf> = self.watch_folders(&mut on_access).into();
        let mut current = engine();
        loop {
            let latest = engine();
            if !Arc::ptr_eq(&current, &latest) {
                // A new threat list may recognise files that passed before.
                current = latest;
                backlog = self.watched.iter().cloned().collect();
            }
            let burst = Instant::now();
            while burst.elapsed() < BURST
                && let Some(path) = backlog.pop_front()
            {
                let is_folder = std::fs::symlink_metadata(&path).is_ok_and(|info| info.is_dir());
                if !is_folder {
                    self.check(&current, &path, &mut on_file);
                } else if !path.starts_with(&self.ignore) {
                    backlog.extend(std::fs::read_dir(&path).into_iter().flatten().flatten().map(|e| e.path()));
                }
            }
            match self.changes.recv_timeout(Duration::from_millis(100)) {
                Ok(Ok(event)) => {
                    if event.need_rescan() || waiting.len() > MOST_WAITING {
                        // The system dropped some changes, so look at everything.
                        waiting.clear();
                        backlog = self.watched.iter().cloned().collect();
                        continue;
                    }
                    if !matches!(event.kind, notify::EventKind::Remove(_) | notify::EventKind::Access(_)) {
                        let now = Instant::now();
                        for path in event.paths.into_iter().filter(|p| !p.starts_with(&self.ignore)) {
                            waiting.entry(path).and_modify(|(_, last)| *last = now).or_insert((now, now));
                        }
                    }
                }
                Ok(Err(_)) | Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
            let ready: Vec<PathBuf> = waiting
                .iter()
                .filter(|(_, (first, last))| last.elapsed() >= QUIET || first.elapsed() >= PATIENCE)
                .map(|(path, _)| path.clone())
                .collect();
            for path in ready {
                waiting.remove(&path);
                self.check(&current, &path, &mut on_file);
            }
            if looked.elapsed() >= RECHECK {
                looked = Instant::now();
                backlog.extend(self.watch_folders(&mut on_access));
            }
        }
    }

    fn check(&self, engine: &Engine, path: &Path, on_file: &mut impl FnMut(&Path, Result<Report, ScanError>)) {
        // Already gone, or a link to something that is checked in its own place.
        let Ok(info) = std::fs::symlink_metadata(path) else { return };
        if info.is_dir() || info.is_file() {
            engine.scan_tree(path, &mut |file, result| {
                if !file.starts_with(&self.ignore) {
                    on_file(file, result);
                }
            });
        }
    }

    /// Starts watching any folder that has become available. Returns the new ones.
    fn watch_folders(&mut self, on_access: &mut impl FnMut(Access)) -> Vec<PathBuf> {
        let mut access = Access::default();
        let mut added = vec![];
        for folder in &self.folders {
            match std::fs::read_dir(folder) {
                Ok(_) => {
                    if self.watched.contains(folder) || self.watcher.watch(folder, RecursiveMode::Recursive).is_ok() {
                        if self.watched.insert(folder.clone()) {
                            added.push(folder.clone());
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
        on_access(access);
        added
    }
}
