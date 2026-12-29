//! Ends a program and everything it started, on Windows.

use crate::StopError;
use crate::people::{families, look, look_at};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::OnceLock;
use sysinfo::{Pid, Process};

/// Windows reports a start in small steps, but remembers it here only in whole seconds.
const SECOND: u64 = 1_000_000;

/// Stops the program that has this number *and* start time, with its children.
/// Returns the numbers of the programs that were ended.
pub fn stop(pid: u32, start_time: u64) -> Result<Vec<u32>, StopError> {
    let system = look_at(pid).ok_or(StopError::NotAllowed)?;
    let target = system.process(Pid::from_u32(pid)).ok_or(StopError::Gone)?;
    // The report comes a moment after the start, so it can fall in the next second.
    if (start_time / SECOND).checked_sub(target.start_time()).is_none_or(|late| late > 1) {
        return Err(StopError::Gone);
    }
    if is_protected(target) {
        return Err(StopError::Protected);
    }
    // Every moment counts, so end it before looking for others.
    let mut refused = !target.kill();
    let mut ended = if refused { vec![] } else { vec![pid] };
    // Windows cannot freeze a program, so look again until nothing it started is left.
    let mut family = HashMap::from([(pid, target.start_time())]);
    loop {
        let everyone = families().ok_or(StopError::NotAllowed)?;
        // A number may have belonged to someone else before, so a child is never older than its parent.
        let is_child = |child: &&Process| {
            let parent = child.parent().and_then(|parent| family.get(&parent.as_u32()));
            parent.is_some_and(|began| child.start_time() >= *began) && !family.contains_key(&child.pid().as_u32())
        };
        let children: Vec<(u32, u64)> =
            everyone.processes().values().filter(is_child).map(|c| (c.pid().as_u32(), c.start_time())).collect();
        if children.is_empty() {
            break;
        }
        for (number, began) in children {
            let system = look_at(number);
            let child = system.as_ref().and_then(|system| system.process(Pid::from_u32(number)));
            if child.is_some_and(is_protected) {
                // What it started itself is left alone too, because nothing starts later than this.
                family.insert(number, u64::MAX);
                continue;
            }
            family.insert(number, began);
            let Some(child) = child else { continue };
            if child.kill() {
                ended.push(number);
            } else {
                refused = true;
            }
        }
    }
    match (ended.is_empty(), refused) {
        (false, _) => Ok(ended),
        (true, true) if look_at(pid).is_some_and(|now| now.process(Pid::from_u32(pid)).is_some()) => {
            Err(StopError::NotAllowed)
        }
        (true, _) => Err(StopError::Gone),
    }
}

/// Ends every program that was started from this file.
pub fn stop_running_from(file: &Path) {
    let Some(system) = look() else { return };
    // A program can be started by the short form of its path, such as `C:\Users\ANNBRO~1\x.exe`.
    let Ok(file) = file.canonicalize() else { return };
    let same = |path: &Path| path.canonicalize().is_ok_and(|path| path == file);
    for process in system.processes().values().filter(|process| process.exe().is_some_and(same)) {
        let _ = stop(process.pid().as_u32(), process.start_time() * SECOND);
    }
}

/// Programs of Windows that keep the session alive, Haltward itself, and whatever started Haltward.
fn is_protected(process: &Process) -> bool {
    let pid = process.pid().as_u32();
    // 0 and 4 are Windows itself. If the path cannot be read, leave the program alone.
    pid <= 4 || process.exe().is_none_or(is_of_session) || ours().contains(&(pid, process.start_time()))
}

/// This program and everything above it, each with its start time. These never change, and finding them takes a
/// moment, so do it before the first dangerous command.
pub fn ours() -> &'static HashSet<(u32, u64)> {
    static OURS: OnceLock<HashSet<(u32, u64)>> = OnceLock::new();
    OURS.get_or_init(ancestors)
}

fn ancestors() -> HashSet<(u32, u64)> {
    let Some(system) = families() else { return HashSet::new() };
    let mut found = HashSet::new();
    let mut next = Some((std::process::id(), u64::MAX));
    while let Some((pid, younger)) = next {
        let Some(process) = system.process(Pid::from_u32(pid)).filter(|p| p.start_time() <= younger) else { break };
        // A number can be used again, and then two programs could seem to be each other's parent.
        if !found.insert((pid, process.start_time())) {
            break;
        }
        next = process.parent().map(|parent| (parent.as_u32(), process.start_time()));
    }
    found
}

/// Tools an attack can borrow, such as cmd, PowerShell and mshta, live in the same folder and are not listed.
fn is_of_session(path: &Path) -> bool {
    const SESSION: &[&str] = &[
        "csrss.exe",
        "dwm.exe",
        "explorer.exe",
        "fontdrvhost.exe",
        "logonui.exe",
        "lsaiso.exe",
        "lsass.exe",
        "services.exe",
        "sihost.exe",
        "smss.exe",
        "spoolsv.exe",
        "svchost.exe",
        "taskhostw.exe",
        "wininit.exe",
        "winlogon.exe",
    ];
    let lower = |path: &Path| path.to_string_lossy().to_lowercase();
    let is_there = lower(path).starts_with(&format!("{}\\", lower(&crate::places::windows())));
    is_there && path.file_name().is_some_and(|name| SESSION.contains(&name.to_string_lossy().to_lowercase().as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Child, Command};
    use std::time::Duration;

    fn start(script: &str) -> Child {
        Command::new("cmd").args(["/d", "/c", script]).stdout(std::process::Stdio::null()).spawn().unwrap()
    }
    fn start_time(pid: u32) -> u64 {
        look().unwrap().process(Pid::from_u32(pid)).unwrap().start_time() * SECOND
    }

    #[test]
    fn a_program_and_its_children_end_but_others_do_not() {
        let mut other = start("ping -n 20 127.0.0.1");
        let mut target = start("cmd /d /c ping -n 21 127.0.0.1");
        std::thread::sleep(Duration::from_millis(700));
        let ended = stop(target.id(), start_time(target.id())).unwrap();
        assert!(ended.len() >= 3, "{ended:?}");
        target.wait().unwrap();
        let now = look().unwrap();
        assert!(ended.iter().all(|pid| now.process(Pid::from_u32(*pid)).is_none()));
        assert!(other.try_wait().unwrap().is_none(), "an unrelated program was stopped");
        stop(other.id(), start_time(other.id())).unwrap();
        other.wait().unwrap();
    }

    #[test]
    fn a_reused_number_is_left_alone() {
        let mut child = start("ping -n 20 127.0.0.1");
        let began = start_time(child.id());
        assert_eq!(stop(child.id(), began - 2 * SECOND), Err(StopError::Gone));
        assert_eq!(stop(child.id(), began + 3 * SECOND), Err(StopError::Gone));
        assert!(child.try_wait().unwrap().is_none());
        stop(child.id(), began).unwrap();
        child.wait().unwrap();
        assert_eq!(stop(child.id(), began), Err(StopError::Gone));
    }

    #[test]
    fn programs_of_the_session_and_haltward_are_protected() {
        assert_eq!(stop(std::process::id(), start_time(std::process::id())), Err(StopError::Protected));
        let everyone = look().unwrap();
        let service = everyone.processes().values().find(|p| p.name().eq_ignore_ascii_case("svchost.exe"));
        assert!(service.is_some_and(is_protected));
        assert!(is_of_session(Path::new(r"C:\Windows\System32\LSASS.exe")));
        assert!(!is_of_session(Path::new(r"C:\Windows\System32\mshta.exe")));
        // A name alone protects nothing.
        assert!(!is_of_session(Path::new(r"C:\Users\Ann\Downloads\lsass.exe")));
    }
}
