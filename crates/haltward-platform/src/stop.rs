//! Ends a program and everything it started.

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum StopError {
    #[error("it had already finished")]
    Gone,
    #[error("it belongs to the system")]
    Protected,
    #[error("the system did not allow it")]
    NotAllowed,
    #[error("stopping programs is not available on this system yet")]
    Unsupported,
}

/// Stops the program that has this number *and* start time, with its children.
/// Returns the numbers of the programs that were ended.
#[cfg(target_os = "macos")]
pub fn stop(pid: u32, start_time: u64) -> Result<Vec<u32>, StopError> {
    use crate::process::{list_all, read_facts};
    use rustix::process::Signal;
    use std::collections::HashMap;

    let current = |pid: u32| read_facts(pid).map(|f| f.start_time);
    if current(pid) != Some(start_time) {
        return Err(StopError::Gone);
    }
    if is_protected(pid) {
        return Err(StopError::Protected);
    }

    // Freeze first, so nothing can start new programs while we look for children.
    signal(pid, Signal::STOP)?;
    if current(pid) != Some(start_time) {
        // The number changed hands in between. Let the newcomer carry on.
        let _ = signal(pid, Signal::CONT);
        return Err(StopError::Gone);
    }
    let mut frozen = HashMap::from([(pid, start_time)]);
    loop {
        let children: Vec<(u32, u64)> = list_all()
            .into_iter()
            .filter(|child| !frozen.contains_key(child) && *child != std::process::id())
            .filter_map(|child| Some((child, read_facts(child)?)))
            .filter(|(_, facts)| facts.parent.is_some_and(|parent| frozen.contains_key(&parent)))
            .map(|(child, facts)| (child, facts.start_time))
            .collect();
        if children.is_empty() {
            break;
        }
        for (child, started) in children {
            let _ = signal(child, Signal::STOP);
            frozen.insert(child, started);
        }
    }

    let mut ended = vec![];
    for (program, started) in frozen {
        if current(program) == Some(started) && signal(program, Signal::KILL).is_ok() {
            ended.push(program);
        }
    }
    if ended.is_empty() { Err(StopError::NotAllowed) } else { Ok(ended) }
}

#[cfg(not(target_os = "macos"))]
pub fn stop(_: u32, _: u64) -> Result<Vec<u32>, StopError> {
    Err(StopError::Unsupported)
}

#[cfg(target_os = "macos")]
fn signal(pid: u32, signal: rustix::process::Signal) -> Result<(), StopError> {
    use rustix::io::Errno;
    let pid = i32::try_from(pid).ok().and_then(rustix::process::Pid::from_raw).ok_or(StopError::Gone)?;
    rustix::process::kill_process(pid, signal).map_err(|e| match e {
        Errno::SRCH => StopError::Gone,
        _ => StopError::NotAllowed,
    })
}

/// System programs, Haltward itself, and whatever started Haltward.
#[cfg(target_os = "macos")]
fn is_protected(pid: u32) -> bool {
    // Tools an attack can borrow, such as sh, curl and osascript, live in /bin and /usr/bin and are not listed.
    const SYSTEM: &[&str] = &["/System/", "/usr/libexec/", "/usr/sbin/", "/sbin/"];
    let mut ancestor = Some(std::process::id());
    while let Some(current) = ancestor.filter(|p| *p > 1) {
        if current == pid {
            return true;
        }
        ancestor = crate::process::read_facts(current).and_then(|f| f.parent);
    }
    let Ok(number) = i32::try_from(pid) else { return true };
    pid <= 1
        // If the path cannot be read, leave the program alone.
        || libproc::proc_pid::pidpath(number).map_or(true, |path| SYSTEM.iter().any(|s| path.starts_with(s)))
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use crate::process::{list_all, read_facts};
    use std::process::Command;
    use std::time::Duration;

    fn start_time(pid: u32) -> u64 {
        read_facts(pid).unwrap().start_time
    }

    #[test]
    fn a_program_and_its_children_end_but_others_do_not() {
        let mut other = Command::new("/bin/sleep").arg("20").spawn().unwrap();
        let mut target = Command::new("/bin/sh").args(["-c", "sh -c 'sleep 21; true'; true"]).spawn().unwrap();
        std::thread::sleep(Duration::from_millis(300));
        let child =
            list_all().into_iter().find(|p| read_facts(*p).is_some_and(|f| f.parent == Some(target.id()))).unwrap();
        assert_eq!(stop(target.id(), start_time(target.id())).unwrap().len(), 3);
        assert!(!target.wait().unwrap().success());
        std::thread::sleep(Duration::from_millis(200));
        assert!(read_facts(child).is_none(), "the child is still running");
        assert!(other.try_wait().unwrap().is_none(), "an unrelated program was stopped");
        other.kill().unwrap();
        other.wait().unwrap();
    }

    #[test]
    fn a_reused_number_is_left_alone() {
        let mut child = Command::new("/bin/sleep").arg("20").spawn().unwrap();
        assert_eq!(stop(child.id(), start_time(child.id()) - 1), Err(StopError::Gone));
        assert!(child.try_wait().unwrap().is_none());
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(stop(child.id(), 0), Err(StopError::Gone));
    }

    #[test]
    fn system_programs_and_haltward_are_protected() {
        assert!(is_protected(1));
        assert!(is_protected(std::process::id()));
        assert_eq!(stop(std::process::id(), start_time(std::process::id())), Err(StopError::Protected));
        let finder = list_all().into_iter().find(|p| {
            i32::try_from(*p)
                .ok()
                .and_then(|p| libproc::proc_pid::pidpath(p).ok())
                .is_some_and(|p| p.starts_with("/System/"))
        });
        assert!(is_protected(finder.expect("no system program found")));
    }
}
