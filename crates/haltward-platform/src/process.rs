use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};
use sysinfo::System;
#[cfg(not(target_os = "linux"))]
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, UpdateKind};

/// A new process first shows its parent's arguments, then switches to its own.
/// Keep looking for this long so the switch is not missed.
const SETTLING: Duration = Duration::from_secs(1);
/// Nearly all programs switch within a few milliseconds. After `CLOSELY`, Linux looks only now and then, because
/// it looks so often that reading every new program each time would keep the processor busy.
const CLOSELY: Duration = Duration::from_millis(50);
const NOW_AND_THEN: Duration = Duration::from_millis(if cfg!(target_os = "linux") { 100 } else { 0 });
/// A program that cannot be found for this long has ended.
const GONE: Duration = Duration::from_millis(100);

/// A program that has just started.
#[derive(Clone, Debug)]
pub struct ProcessEvent {
    pub pid: u32,
    pub parent: Option<u32>,
    /// Microseconds since 1970. With `pid`, identifies a program even after the number is reused.
    pub start_time: u64,
    /// The user running it. On Windows, look it up with `person_running` when it is needed.
    pub user: Option<u32>,
    /// Programs started together in one pipe share a group. Not known on Windows.
    pub group: Option<u32>,
    pub argv: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
#[error("running programs could not be listed: {0}")]
pub struct WatchError(String);

struct Settling {
    since: Instant,
    looked: Instant,
    argv: Vec<String>,
}

/// Finds new programs by looking repeatedly. Very short-lived ones can be missed, except on Windows, which tells an
/// administrator about every start.
pub struct ProcessWatcher {
    system: System,
    known: HashSet<u32>,
    settling: HashMap<u32, Settling>,
    #[cfg(target_os = "linux")]
    counter: Counter,
    /// Missing without administrator rights, as in a preview.
    #[cfg(windows)]
    starts: Option<crate::starts::Starts>,
    #[cfg(windows)]
    listed: bool,
}

impl ProcessWatcher {
    /// The first poll also reports programs that were already running, so nothing hides by starting first.
    pub fn new() -> Result<Self, WatchError> {
        let system = System::new().map_err(|e| WatchError(format!("{e:?}")))?;
        #[cfg(windows)]
        crate::stop_windows::ours();
        Ok(Self {
            system,
            known: HashSet::new(),
            settling: HashMap::new(),
            #[cfg(target_os = "linux")]
            counter: Counter::default(),
            #[cfg(windows)]
            starts: crate::starts::Starts::new(),
            #[cfg(windows)]
            listed: false,
        })
    }

    /// Reports programs that appeared, or replaced themselves, since the last call.
    pub fn poll(&mut self) -> Result<Vec<ProcessEvent>, WatchError> {
        #[cfg(windows)]
        if let Some(starts) = &self.starts {
            let mut events = starts.poll();
            if !std::mem::replace(&mut self.listed, true) {
                events.extend(self.look()?);
            }
            return Ok(events);
        }
        self.look()
    }

    fn look(&mut self) -> Result<Vec<ProcessEvent>, WatchError> {
        let now = Instant::now();
        for pid in self.arrivals()? {
            self.settling.insert(pid, Settling { since: now, looked: now, argv: vec![] });
        }
        self.settling.retain(|pid, new| self.known.contains(pid) && now.duration_since(new.since) < SETTLING);
        if self.settling.is_empty() {
            return Ok(vec![]);
        }

        let due =
            |new: &Settling| now.duration_since(new.since) < CLOSELY || now.duration_since(new.looked) >= NOW_AND_THEN;
        let pids: Vec<u32> = self.settling.iter().filter(|(_, new)| due(new)).map(|(pid, _)| *pid).collect();
        if pids.is_empty() {
            return Ok(vec![]);
        }
        let mut arguments = arguments(&mut self.system, &pids);

        let mut events = vec![];
        for pid in pids {
            let Some(new) = self.settling.get_mut(&pid) else { continue };
            new.looked = now;
            let Some(argv) = arguments.remove(&pid) else {
                if now.duration_since(new.since) >= GONE {
                    self.settling.remove(&pid);
                }
                continue;
            };
            if argv.is_empty() || argv == new.argv {
                continue;
            }
            new.argv.clone_from(&argv);
            if let Some(facts) = facts(pid, &self.system) {
                events.push(facts.event(pid, argv));
            }
        }
        Ok(events)
    }

    /// Numbers that were not there at the last call.
    #[cfg(target_os = "linux")]
    fn arrivals(&mut self) -> Result<Vec<u32>, WatchError> {
        if let Some(mut new) = self.counter.arrivals() {
            new.retain(|pid| self.known.insert(*pid));
            return Ok(new);
        }
        self.arrivals_from_list()
    }

    #[cfg(not(target_os = "linux"))]
    fn arrivals(&mut self) -> Result<Vec<u32>, WatchError> {
        self.arrivals_from_list()
    }

    fn arrivals_from_list(&mut self) -> Result<Vec<u32>, WatchError> {
        let current = list(&mut self.system)?;
        let new = current.difference(&self.known).copied().collect();
        self.known = current;
        Ok(new)
    }

    /// Programs running beside this one in the same pipe, in order, including itself.
    /// They must share a group and a parent and have started within a few seconds of each other.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub fn pipeline_of(&mut self, event: &ProcessEvent) -> Vec<ProcessEvent> {
        const TOGETHER: u64 = 5_000_000;
        let mut members: Vec<(u32, Facts)> = list_all()
            .into_iter()
            .filter_map(|pid| Some((pid, read_facts(pid)?)))
            .filter(|(_, f)| f.group == event.group && f.parent == event.parent)
            .filter(|(_, f)| f.start_time.abs_diff(event.start_time) < TOGETHER)
            .collect();
        members.sort_by_key(|(pid, facts)| (facts.start_time, *pid));
        let pids: Vec<u32> = members.iter().map(|(pid, _)| *pid).collect();
        let mut arguments = arguments(&mut self.system, &pids);
        members.into_iter().filter_map(|(pid, facts)| Some(facts.event(pid, arguments.remove(&pid)?))).collect()
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    pub fn pipeline_of(&mut self, event: &ProcessEvent) -> Vec<ProcessEvent> {
        vec![event.clone()]
    }
}

/// Linux hands out numbers in order and tells which was the last. So most looks need one small file instead of a
/// list of everything, which would keep the processor busy.
#[cfg(target_os = "linux")]
#[derive(Default)]
struct Counter {
    newest: u32,
    /// Numbers that were given out a moment ago, before their program could be seen.
    early: Vec<u32>,
    listed: Option<Instant>,
}

#[cfg(target_os = "linux")]
impl Counter {
    /// Programs with a new number, or None when it is time to list everything. A list also finds numbers that did
    /// not come in order.
    fn arrivals(&mut self) -> Option<Vec<u32>> {
        const LIST_EVERY: Duration = Duration::from_secs(2);
        const MANY: u32 = 2000;
        let newest = Self::newest();
        let before = std::mem::replace(&mut self.newest, newest.unwrap_or(0));
        let recent = self.listed.is_some_and(|when| when.elapsed() < LIST_EVERY);
        let Some(newest) = newest.filter(|newest| recent && before != 0 && (before..before + MANY).contains(newest))
        else {
            self.listed = Some(Instant::now());
            self.early.clear();
            return None;
        };
        let mut found = vec![];
        let early = std::mem::take(&mut self.early);
        for (pid, again) in early.into_iter().map(|pid| (pid, true)).chain((before + 1..=newest).map(|p| (p, false))) {
            match is_program(pid) {
                Some(true) => found.push(pid),
                // Threads share these numbers.
                Some(false) => {}
                None if again => {}
                None => self.early.push(pid),
            }
        }
        Some(found)
    }

    fn newest() -> Option<u32> {
        std::fs::read_to_string("/proc/loadavg").ok()?.split_whitespace().last()?.parse().ok()
    }
}

/// False for a thread of a program. None if nothing has this number.
#[cfg(target_os = "linux")]
fn is_program(pid: u32) -> Option<bool> {
    let status = std::fs::read(format!("/proc/{pid}/status")).ok()?;
    let status = String::from_utf8_lossy(&status);
    let program: u32 = status.lines().find_map(|line| line.strip_prefix("Tgid:"))?.trim().parse().ok()?;
    Some(program == pid)
}

/// The arguments of each of these programs that still runs.
#[cfg(not(target_os = "linux"))]
fn arguments(system: &mut System, pids: &[u32]) -> HashMap<u32, Vec<String>> {
    let numbers: Vec<Pid> = pids.iter().map(|pid| Pid::from_u32(*pid)).collect();
    let kind = ProcessRefreshKind::nothing().without_tasks().with_cmd(UpdateKind::Always);
    system.refresh_processes_specifics(ProcessesToUpdate::Some(&numbers), true, kind);
    let argv = |process: &sysinfo::Process| process.cmd().iter().map(|a| a.to_string_lossy().into_owned()).collect();
    pids.iter().filter_map(|pid| Some((*pid, argv(system.process(Pid::from_u32(*pid))?)))).collect()
}

/// Read directly, because the library goes through every running program even when asked about one.
#[cfg(target_os = "linux")]
fn arguments(_: &mut System, pids: &[u32]) -> HashMap<u32, Vec<String>> {
    pids.iter().filter_map(|pid| Some((*pid, arguments_of(*pid)?))).collect()
}

/// Empty while a program is starting, and for parts of the system itself.
#[cfg(target_os = "linux")]
fn arguments_of(pid: u32) -> Option<Vec<String>> {
    use std::io::Read;
    /// The most that Linux passes to a program unless someone raised the limit.
    const LONGEST: u64 = 2 * 1024 * 1024;
    let mut bytes = vec![];
    std::fs::File::open(format!("/proc/{pid}/cmdline")).ok()?.take(LONGEST).read_to_end(&mut bytes).ok()?;
    if bytes.is_empty() {
        return Some(vec![]);
    }
    let text = bytes.strip_suffix(&[0]).unwrap_or(&bytes);
    Some(text.split(|byte| *byte == 0).map(|part| String::from_utf8_lossy(part).into_owned()).collect())
}

/// What the system knows about a program besides its arguments.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Facts {
    pub parent: Option<u32>,
    pub start_time: u64,
    pub user: Option<u32>,
    pub group: Option<u32>,
}

impl Facts {
    fn event(self, pid: u32, argv: Vec<String>) -> ProcessEvent {
        let Self { parent, start_time, user, group } = self;
        ProcessEvent { pid, parent, start_time, user, group, argv }
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn facts(pid: u32, _: &System) -> Option<Facts> {
    read_facts(pid)
}

#[cfg(target_os = "macos")]
pub(crate) fn read_facts(pid: u32) -> Option<Facts> {
    use libproc::{bsd_info::BSDInfo, proc_pid::pidinfo};
    let info = pidinfo::<BSDInfo>(i32::try_from(pid).ok()?, 0).ok()?;
    Some(Facts {
        parent: Some(info.pbi_ppid),
        start_time: info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec,
        user: Some(info.pbi_uid),
        group: Some(info.pbi_pgid),
    })
}

/// Fields are counted from the end of the name, because a name may hold spaces and brackets.
#[cfg(target_os = "linux")]
pub(crate) fn read_facts(pid: u32) -> Option<Facts> {
    use std::os::unix::fs::MetadataExt;
    /// Linux always reports these times in hundredths of a second.
    const TICK: u64 = 10_000;
    let folder = format!("/proc/{pid}");
    let stat = std::fs::read(format!("{folder}/stat")).ok()?;
    let stat = String::from_utf8_lossy(&stat);
    let fields: Vec<&str> = stat.rsplit_once(')')?.1.split_whitespace().collect();
    // Finished programs stay listed until whoever started them has noticed.
    if matches!(*fields.first()?, "Z" | "X") {
        return None;
    }
    Some(Facts {
        parent: fields.get(1)?.parse().ok().filter(|parent| *parent != 0),
        group: fields.get(2)?.parse().ok(),
        start_time: started_at()? + fields.get(19)?.parse::<u64>().ok()? * TICK,
        user: Some(std::fs::metadata(folder).ok()?.uid()),
    })
}

/// When the computer started, in microseconds. Read once, because Linux moves it when the clock is corrected.
#[cfg(target_os = "linux")]
fn started_at() -> Option<u64> {
    static STARTED: std::sync::OnceLock<Option<u64>> = std::sync::OnceLock::new();
    *STARTED.get_or_init(|| {
        let stat = std::fs::read_to_string("/proc/stat").ok()?;
        let seconds: u64 = stat.lines().find_map(|line| line.strip_prefix("btime "))?.trim().parse().ok()?;
        Some(seconds * 1_000_000)
    })
}

#[cfg(windows)]
fn facts(pid: u32, system: &System) -> Option<Facts> {
    let process = system.process(Pid::from_u32(pid))?;
    Some(Facts {
        parent: process.parent().map(Pid::as_u32),
        start_time: process.start_time() * 1_000_000,
        user: None,
        group: None,
    })
}

#[cfg(target_os = "macos")]
pub(crate) fn list_all() -> Vec<u32> {
    use libproc::processes::{ProcFilter, pids_by_type};
    pids_by_type(ProcFilter::All).unwrap_or_default()
}

#[cfg(target_os = "linux")]
pub(crate) fn list_all() -> Vec<u32> {
    let entries = std::fs::read_dir("/proc").into_iter().flatten().flatten();
    entries.filter_map(|entry| entry.file_name().to_str()?.parse().ok()).collect()
}

/// Numbers only. This is far cheaper than reading details of every process.
#[cfg(target_os = "macos")]
fn list(_: &mut System) -> Result<HashSet<u32>, WatchError> {
    use libproc::processes::{ProcFilter, pids_by_type};
    let pids = pids_by_type(ProcFilter::All).map_err(|e| WatchError(e.to_string()))?;
    Ok(pids.into_iter().collect())
}

#[cfg(target_os = "linux")]
fn list(_: &mut System) -> Result<HashSet<u32>, WatchError> {
    let pids: HashSet<u32> = list_all().into_iter().collect();
    if pids.is_empty() { Err(WatchError("/proc is empty".into())) } else { Ok(pids) }
}

#[cfg(windows)]
fn list(system: &mut System) -> Result<HashSet<u32>, WatchError> {
    system.refresh_processes_specifics(ProcessesToUpdate::All, true, ProcessRefreshKind::nothing().without_tasks());
    Ok(system.processes().keys().map(|pid| pid.as_u32()).collect())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn a_new_program_is_reported_with_its_own_arguments() {
        let mut watcher = ProcessWatcher::new().unwrap();
        let mut child = Command::new("/bin/sh").args(["-c", "sleep 2; : haltward-marker"]).spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut found = None;
        while found.is_none() && Instant::now() < deadline {
            found = watcher.poll().unwrap().into_iter().find(|e| e.argv.iter().any(|a| a.contains("haltward-marker")));
            std::thread::sleep(Duration::from_millis(10));
        }
        child.kill().unwrap();
        child.wait().unwrap();
        let event = found.expect("the new program was not seen");
        assert_eq!(event.pid, child.id());
        assert_eq!(event.parent, Some(std::process::id()));
        assert!(event.start_time > 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn threads_are_not_mistaken_for_programs() {
        let mut watcher = ProcessWatcher::new().unwrap();
        watcher.poll().unwrap();
        let threads: Vec<_> =
            (0..8).map(|_| std::thread::spawn(|| std::thread::sleep(Duration::from_millis(400)))).collect();
        let child = Command::new("/bin/sleep").arg("0.31").spawn().unwrap().wait_with_output();
        let mut own = vec![];
        for _ in 0..5 {
            own.extend(watcher.poll().unwrap().into_iter().filter(|e| e.argv == std::env::args().collect::<Vec<_>>()));
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(own.is_empty(), "{own:?}");
        child.unwrap();
        threads.into_iter().for_each(|thread| thread.join().unwrap());
    }

    #[test]
    fn programs_in_one_pipe_are_found_together() {
        let mut watcher = ProcessWatcher::new().unwrap();
        // `sh -m` gives the pipe its own group, as an interactive terminal does.
        let mut child = Command::new("/bin/sh").args(["-m", "-c", "sleep 2.11 | sleep 2.12; true"]).spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut names = vec![];
        while names.len() < 2 && Instant::now() < deadline {
            let events = watcher.poll().unwrap();
            if let Some(event) = events.iter().find(|e| e.argv == ["sleep", "2.12"]) {
                names = watcher.pipeline_of(event).into_iter().map(|e| e.argv.join(" ")).collect();
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(names, ["sleep 2.11", "sleep 2.12"]);
    }

    #[test]
    fn a_program_that_replaces_itself_is_reported_again() {
        let mut watcher = ProcessWatcher::new().unwrap();
        let mut child = Command::new("/bin/sh").args(["-c", "sleep 0.3; exec sleep 1.75"]).spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut seen = false;
        while !seen && Instant::now() < deadline {
            seen = watcher.poll().unwrap().iter().any(|e| e.pid == child.id() && e.argv == ["sleep", "1.75"]);
            std::thread::sleep(Duration::from_millis(10));
        }
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(seen);
    }
}
