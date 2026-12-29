//! What happened, one JSON object per line. Secrets are removed before anything gets here.

use haltward_ipc::{Event, Found};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const LIMIT: u64 = 5 * 1024 * 1024;

pub struct History {
    path: PathBuf,
    limit: u64,
    /// Counted once at the start and then with each event, because people ask every few seconds.
    found: HashMap<u32, Found>,
}

impl History {
    pub fn open(folder: &Path) -> Self {
        let mut history = Self { path: folder.join("history.jsonl"), limit: LIMIT, found: HashMap::new() };
        for event in history.recent(usize::MAX, 0) {
            history.found.entry(event.user).or_default().add(&event);
        }
        history
    }

    /// Root sees all.
    pub fn found(&self, user: u32) -> Found {
        let seen = self.found.iter().filter(|(owner, _)| user == 0 || **owner == user).map(|(_, found)| found);
        seen.fold(Found::default(), |all, one| Found {
            commands: all.commands + one.commands,
            websites: all.websites + one.websites,
            files: all.files + one.files,
            to_check: all.to_check + one.to_check,
        })
    }

    pub fn add(&mut self, event: &Event) -> io::Result<()> {
        if fs::metadata(&self.path).is_ok_and(|m| m.len() >= self.limit) {
            fs::rename(&self.path, self.older())?;
        }
        let mut options = OpenOptions::new();
        options.read(true).append(true).create(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(&self.path)?;
        let mut line = serde_json::to_vec(event)?;
        line.push(b'\n');
        if !ends_with_newline(&mut file)? {
            // Power was lost halfway through the last line. Do not join this one to it.
            line.insert(0, b'\n');
        }
        file.write_all(&line)?;
        self.found.entry(event.user).or_default().add(event);
        Ok(())
    }

    /// Newest first, limited to what this user may see. Root sees all.
    pub fn recent(&self, limit: usize, user: u32) -> Vec<Event> {
        let mut events = vec![];
        for path in [&self.path, &self.older()] {
            let text = fs::read(path).unwrap_or_default();
            let lines = text.rsplit(|b| *b == b'\n').filter_map(|line| serde_json::from_slice::<Event>(line).ok());
            events.extend(lines.filter(|e| user == 0 || e.user == user).take(limit - events.len()));
        }
        events
    }

    fn older(&self) -> PathBuf {
        self.path.with_file_name("history.1.jsonl")
    }
}

fn ends_with_newline(file: &mut File) -> io::Result<bool> {
    if file.metadata()?.len() == 0 {
        return Ok(true);
    }
    file.seek(SeekFrom::End(-1))?;
    let mut last = [0];
    file.read_exact(&mut last)?;
    Ok(last == *b"\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use haltward_ipc::Outcome;

    fn event(title: &str, user: u32) -> Event {
        let (body, subject, rules) = (String::new(), String::new(), vec![]);
        Event { time: 1, outcome: Outcome::Noticed, title: title.into(), body, subject, rules, user }
    }
    fn titles(events: &[Event]) -> Vec<&str> {
        events.iter().map(|e| e.title.as_str()).collect()
    }

    #[test]
    fn people_see_their_own_events_newest_first() {
        let dir = tempfile::tempdir().unwrap();
        let mut history = History::open(dir.path());
        assert!(history.recent(5, 0).is_empty());
        for (title, user) in [("a", 1), ("b", 2), ("c", 1)] {
            history.add(&event(title, user)).unwrap();
        }
        assert_eq!(titles(&history.recent(5, 1)), ["c", "a"]);
        assert_eq!(titles(&history.recent(2, 0)), ["c", "b"]);
    }

    #[test]
    fn what_was_found_is_counted_for_each_person_and_outlives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let mut history = History::open(dir.path());
        assert_eq!(history.found(1), Found::default());
        let website = vec![haltward_ipc::BAD_WEBSITE.to_string()];
        for (outcome, rules, user) in [
            (Outcome::Stopped, vec![], 1),
            (Outcome::Stopped, website.clone(), 1),
            (Outcome::Stopped, website, 2),
            (Outcome::Quarantined, vec![], 1),
            (Outcome::Noticed, vec![], 1),
            (Outcome::Failed, vec![], 1),
        ] {
            history.add(&Event { outcome, rules, ..event("a", user) }).unwrap();
        }
        for history in [&history, &History::open(dir.path())] {
            assert_eq!(history.found(1), Found { commands: 1, websites: 1, files: 1, to_check: 2 });
            assert_eq!(history.found(2), Found { websites: 1, ..Found::default() });
            assert_eq!(history.found(0).websites, 2);
        }
    }

    #[test]
    fn a_broken_line_loses_only_itself_and_old_files_roll_over() {
        let dir = tempfile::tempdir().unwrap();
        let mut history = History::open(dir.path());
        history.add(&event("a", 1)).unwrap();
        OpenOptions::new().append(true).open(&history.path).unwrap().write_all(b"{\"time\":").unwrap();
        history.add(&event("b", 1)).unwrap();
        assert_eq!(titles(&history.recent(9, 1)), ["b", "a"]);
        history.limit = 1;
        history.add(&event("c", 1)).unwrap();
        assert_eq!(titles(&history.recent(9, 1)), ["c", "b", "a"]);
    }
}
