use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

/// A new process first shows its parent's arguments, then switches to its own.
/// Keep looking for this long so the switch is not missed.
const SETTLING: Duration = Duration::from_secs(1);

/// A program that has just started.
#[derive(Clone, Debug)]
pub struct ProcessEvent {
    pub pid: u32,
    pub parent: Option<u32>,
    /// Microseconds since 1970. With `pid`, identifies a program even after the number is reused.
    pub start_time: u64,
    /// The user running it. Only known on macOS for now.
    pub user: Option<u32>,
    /// Programs started together in one pipe share a group. Only known on macOS for now.
    pub group: Option<u32>,
    pub argv: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
#[error("running programs could not be listed: {0}")]
pub struct WatchError(String);

/// Finds new programs by looking repeatedly. Very short-lived ones can be missed.
pub struct ProcessWatcher {
    system: System,
    known: HashSet<u32>,
    settling: HashMap<u32, (Instant, Vec<String>)>,
}

impl ProcessWatcher {
    /// The first poll also reports programs that were already running, so nothing hides by starting first.
    pub fn new() -> Result<Self, WatchError> {
        let system = System::new().map_err(|e| WatchError(format!("{e:?}")))?;
        Ok(Self { system, known: HashSet::new(), settling: HashMap::new() })
    }

    /// Reports programs that appeared, or replaced themselves, since the last call.
    pub fn poll(&mut self) -> Result<Vec<ProcessEvent>, WatchError> {
        let now = Instant::now();
        let current = list(&mut self.system)?;
        self.settling.retain(|pid, (since, _)| current.contains(pid) && now.duration_since(*since) < SETTLING);
        for pid in current.difference(&self.known) {
            self.settling.insert(*pid, (now, vec![]));
        }
        self.known = current;
        if self.settling.is_empty() {
            return Ok(vec![]);
        }

        let pids: Vec<Pid> = self.settling.keys().map(|pid| Pid::from_u32(*pid)).collect();
        let kind = ProcessRefreshKind::nothing().without_tasks().with_cmd(UpdateKind::Always);
        self.system.refresh_processes_specifics(ProcessesToUpdate::Some(&pids), true, kind);

        let mut events = vec![];
        for (pid, (_, last)) in &mut self.settling {
            let Some(process) = self.system.process(Pid::from_u32(*pid)) else { continue };
            let argv: Vec<String> = process.cmd().iter().map(|arg| arg.to_string_lossy().into_owned()).collect();
            if argv.is_empty() || argv == *last {
                continue;
            }
            last.clone_from(&argv);
            if let Some(facts) = facts(*pid, process) {
                events.push(facts.event(*pid, argv));
            }
        }
        Ok(events)
    }

    /// Programs running beside this one in the same pipe, in order, including itself.
    /// They must share a group and a parent and have started within a few seconds of each other.
    #[cfg(target_os = "macos")]
    pub fn pipeline_of(&mut self, event: &ProcessEvent) -> Vec<ProcessEvent> {
        const TOGETHER: u64 = 5_000_000;
        let mut members: Vec<(u32, Facts)> = list_all()
            .into_iter()
            .filter_map(|pid| Some((pid, read_facts(pid)?)))
            .filter(|(_, f)| f.group == event.group && f.parent == event.parent)
            .filter(|(_, f)| f.start_time.abs_diff(event.start_time) < TOGETHER)
            .collect();
        members.sort_by_key(|(pid, facts)| (facts.start_time, *pid));
        let pids: Vec<Pid> = members.iter().map(|(pid, _)| Pid::from_u32(*pid)).collect();
        let kind = ProcessRefreshKind::nothing().without_tasks().with_cmd(UpdateKind::Always);
        self.system.refresh_processes_specifics(ProcessesToUpdate::Some(&pids), true, kind);
        members
            .into_iter()
            .filter_map(|(pid, facts)| {
                let process = self.system.process(Pid::from_u32(pid))?;
                let argv = process.cmd().iter().map(|a| a.to_string_lossy().into_owned()).collect();
                Some(facts.event(pid, argv))
            })
            .collect()
    }

    #[cfg(not(target_os = "macos"))]
    pub fn pipeline_of(&mut self, event: &ProcessEvent) -> Vec<ProcessEvent> {
        vec![event.clone()]
    }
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

#[cfg(target_os = "macos")]
fn facts(pid: u32, _: &sysinfo::Process) -> Option<Facts> {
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

#[cfg(not(target_os = "macos"))]
#[allow(clippy::unnecessary_wraps)]
fn facts(_: u32, process: &sysinfo::Process) -> Option<Facts> {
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

/// Numbers only. This is far cheaper than reading details of every process.
#[cfg(target_os = "macos")]
fn list(_: &mut System) -> Result<HashSet<u32>, WatchError> {
    use libproc::processes::{ProcFilter, pids_by_type};
    let pids = pids_by_type(ProcFilter::All).map_err(|e| WatchError(e.to_string()))?;
    Ok(pids.into_iter().collect())
}

#[cfg(not(target_os = "macos"))]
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

    #[cfg(target_os = "macos")]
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
