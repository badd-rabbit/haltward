//! Who runs a program on Windows.
//!
//! Windows names accounts with long texts (SIDs). Everything else in Haltward uses a number per person, so each
//! text becomes a number. 0 stays reserved for Windows itself, as it is for root elsewhere.

use sha2::{Digest, Sha256};
pub use sysinfo::System;
use sysinfo::{Pid, Process, ProcessRefreshKind, ProcessesToUpdate, UpdateKind};

/// Every running program, with its path.
pub fn look() -> Option<System> {
    let mut system = System::new().ok()?;
    let kind = ProcessRefreshKind::nothing().without_tasks().with_exe(UpdateKind::Always);
    system.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);
    Some(system)
}

/// One program, with its path. Far quicker than looking at all of them.
pub fn look_at(pid: u32) -> Option<System> {
    let mut system = System::new().ok()?;
    let kind = ProcessRefreshKind::nothing().without_tasks().with_exe(UpdateKind::Always);
    system.refresh_processes_specifics(ProcessesToUpdate::Some(&[Pid::from_u32(pid)]), true, kind);
    Some(system)
}

/// Every running program, with only its parent and start time.
pub fn families() -> Option<System> {
    let mut system = System::new().ok()?;
    system.refresh_processes_specifics(ProcessesToUpdate::All, true, ProcessRefreshKind::nothing().without_tasks());
    Some(system)
}

/// The person running this program. 0 for Windows itself.
pub fn person_running(pid: u32) -> Option<u32> {
    let mut system = System::new().ok()?;
    let kind = ProcessRefreshKind::nothing().without_tasks().with_user(UpdateKind::Always);
    system.refresh_processes_specifics(ProcessesToUpdate::Some(&[Pid::from_u32(pid)]), true, kind);
    owner(system.process(Pid::from_u32(pid))?)
}

/// The person who signed in last, or 0 if nobody is signed in. Every desktop has its own Explorer.
pub fn person_at_the_screen() -> u32 {
    let Ok(mut system) = System::new() else { return 0 };
    let kind = ProcessRefreshKind::nothing().without_tasks().with_user(UpdateKind::Always);
    system.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);
    let explorers = system.processes().values().filter(|p| p.name().eq_ignore_ascii_case("explorer.exe"));
    explorers.max_by_key(|process| process.start_time()).and_then(owner).unwrap_or(0)
}

fn owner(process: &Process) -> Option<u32> {
    process.user_id().map(|sid| number(&sid.to_string()))
}

fn number(sid: &str) -> u32 {
    /// Windows itself, and the two accounts it gives its own services.
    const SYSTEM: &[&str] = &["S-1-5-18", "S-1-5-19", "S-1-5-20"];
    if SYSTEM.contains(&sid) {
        return 0;
    }
    let hash = Sha256::digest(sid.as_bytes());
    u32::from_le_bytes([hash[0], hash[1], hash[2], hash[3]]).max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn people_get_their_own_number_and_windows_gets_0() {
        assert_eq!(number("S-1-5-18"), 0);
        let (ann, bob) = (number("S-1-5-21-1-2-3-1001"), number("S-1-5-21-1-2-3-1002"));
        assert!(ann != 0 && bob != 0 && ann != bob);
        assert!(person_running(std::process::id()).is_some_and(|person| person != 0));
    }
}
