//! The guard's side of working with the helper in each person's account.

use crate::files::{Access, names};
use crate::handover::{FromHelper, Link, ToHelper};
use crate::lock;
use crate::messages;
use crate::service::{Allowed, Service, TURNED_OFF, person};
use haltward_ipc::{Guard, GuardState, Held, Response};
use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io;
use std::os::unix::net::UnixStream;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, sync_channel};
use std::time::Duration;

const LAUNCH_AGENT: &str = "/Library/LaunchAgents/org.haltward.notifier.plist";
/// Shorter than the terminal app is willing to wait.
const RESTORE_WAIT: Duration = Duration::from_secs(8);

static CONNECTIONS: AtomicU64 = AtomicU64::new(0);

/// The helper that is connected for one person.
pub struct Helper {
    connection: u64,
    access: Access,
    asking: Vec<PathBuf>,
    jobs: VecDeque<Job>,
}

struct Job {
    held: Held,
    file: File,
    done: SyncSender<Result<(), String>>,
}

pub type Helpers = HashMap<u32, Helper>;

/// Forgets the helper when its connection ends, unless a newer one took its place.
struct Present<'a> {
    service: &'a Service,
    user: u32,
    connection: u64,
}

impl Drop for Present<'_> {
    fn drop(&mut self) {
        let mut helpers = lock(&self.service.helpers);
        if helpers.get(&self.user).is_some_and(|helper| helper.connection == self.connection) {
            helpers.remove(&self.user);
        }
    }
}

impl Service {
    pub fn work_with_helper(&self, stream: UnixStream, user: u32) -> io::Result<()> {
        // Questions to the person can stay open for hours.
        stream.set_read_timeout(None)?;
        let link = Link::new(stream);
        let connection = CONNECTIONS.fetch_add(1, Ordering::Relaxed);
        let _present = Present { service: self, user, connection };
        self.threats.wait_until_settled();
        let mut missed = false;
        link.send(&ToHelper::Fine, None)?;
        loop {
            let engine = self.threats.engine();
            let mut checker = engine.checker();
            loop {
                match link.receive()? {
                    (FromHelper::Folders { access, asking }, _) => {
                        let job = {
                            let mut helpers = lock(&self.helpers);
                            let helper = helpers.entry(user).or_insert_with(|| Helper {
                                connection,
                                access: Access::default(),
                                asking: vec![],
                                jobs: VecDeque::new(),
                            });
                            (helper.connection, helper.access, helper.asking) = (connection, access, asking);
                            // Nothing can be put back before the person has allowed the folders.
                            if helper.asking.is_empty() { helper.jobs.pop_front() } else { None }
                        };
                        let latest = self.threats.engine();
                        if let Some(job) = job {
                            self.restore_through(&link, job)?;
                            link.send(&ToHelper::Fine, None)?;
                        } else if Arc::ptr_eq(&engine, &latest) && !(missed && lock(&self.settings).files) {
                            link.send(&ToHelper::Fine, None)?;
                        } else {
                            // A new threat list may recognise files that passed before, and files that arrived while
                            // the guard was off have not been checked at all.
                            missed = false;
                            link.send(&ToHelper::CheckAgain, None)?;
                            break;
                        }
                    }
                    (FromHelper::File { path }, Some(file)) if is_plain(&path) => {
                        if !lock(&self.settings).files {
                            missed = true;
                        } else if let Some(report) = self.check(&engine, &mut checker, &file) {
                            let mut broken = None;
                            self.judge_file(&path, Some(&path), &report, user, |fingerprint| {
                                let held = self
                                    .quarantine
                                    .hold_copy(&file, &path, fingerprint, messages::reason(&report), user)
                                    .map_err(|error| Some(error.to_string()))?;
                                let answer = link.send(&ToHelper::Remove, None).and_then(|()| link.receive());
                                match answer {
                                    Ok((FromHelper::Removed { error: None }, _)) => Ok(()),
                                    Ok((FromHelper::Removed { error }, _)) => {
                                        let _ = self.quarantine.delete(&held.id, 0);
                                        Err(error)
                                    }
                                    // The original may be gone already, so the copy stays.
                                    Ok(_) => {
                                        broken = Some(io::ErrorKind::InvalidData.into());
                                        Err(Some("the helper stopped answering".into()))
                                    }
                                    Err(error) => {
                                        broken = Some(error);
                                        Err(Some("the helper stopped answering".into()))
                                    }
                                }
                            });
                            if let Some(error) = broken {
                                return Err(error);
                            }
                        }
                        link.send(&ToHelper::Fine, None)?;
                    }
                    _ => return Err(io::ErrorKind::InvalidData.into()),
                }
            }
        }
    }

    fn restore_through(&self, link: &Link, job: Job) -> io::Result<()> {
        let Job { held, file, done } = job;
        link.send(&ToHelper::Restore { path: held.original.clone(), mode: held.mode }, Some(&file))?;
        let (FromHelper::Restored { error }, _) = link.receive()? else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        let result = match error {
            Some(error) => Err(error),
            None => {
                self.allow_file(Allowed { path: held.original, fingerprint: held.fingerprint });
                self.quarantine.delete(&held.id, 0).map(drop).map_err(|error| error.to_string())
            }
        };
        let _ = done.send(result);
        Ok(())
    }

    /// The guard cannot write to private folders, so the helper of the file's owner puts it back.
    pub fn restore_by_helper(&self, held: Held, file: File) -> Response {
        let (done, answer) = sync_channel(1);
        let (id, user, place) = (held.id.clone(), held.user, held.original.display().to_string());
        match lock(&self.helpers).get_mut(&user) {
            None => {
                return Response::Error(
                    "The file was not restored because its owner is not signed in. Sign in and try again.".into(),
                );
            }
            Some(helper) if !helper.asking.is_empty() => {
                return Response::Error(
                    "The file was not restored because macOS is still waiting for you to allow the folder.".into(),
                );
            }
            Some(helper) => helper.jobs.push_back(Job { held, file, done }),
        }
        match answer.recv_timeout(RESTORE_WAIT) {
            Ok(Ok(())) => Response::Done(format!("Restored to {place}.")),
            Ok(Err(error)) => Response::Error(format!("The file was not restored because {error}.")),
            Err(_) => {
                let waiting = lock(&self.helpers).get_mut(&user).is_some_and(|helper| {
                    let before = helper.jobs.len();
                    helper.jobs.retain(|job| job.held.id != id);
                    helper.jobs.len() != before
                });
                if waiting {
                    Response::Error("The file was not restored because Haltward is busy. Try again.".into())
                } else {
                    Response::Done(format!("Still restoring to {place}. Large files take a moment."))
                }
            }
        }
    }

    /// Combines what the guard sees with what the helper of this person sees.
    pub fn files_status(&self, user: u32) -> Guard {
        let shared = lock(&self.files).clone();
        if !lock(&self.settings).files {
            return Guard { name: shared.name, state: GuardState::Off, detail: TURNED_OFF.into() };
        }
        if !self.expects_helper || shared.state != GuardState::On {
            return shared;
        }
        let asker = if user == 0 { person(None) } else { user };
        if asker == 0 {
            let detail = "Watching shared folders. Downloads and Desktop follow when someone signs in.".into();
            return Guard { detail, ..shared };
        }
        let helpers = lock(&self.helpers);
        let (state, detail) = match helpers.get(&asker) {
            None => (
                GuardState::Failed,
                "The part that checks Downloads and Desktop is not running in your account. Haltward keeps trying to start it.".into(),
            ),
            Some(helper) if !helper.asking.is_empty() => (
                GuardState::NeedsPermission,
                format!("macOS is asking whether Haltward may look in {}. Click Allow.", names(&helper.asking)),
            ),
            Some(helper) if !helper.access.refused.is_empty() => (
                GuardState::NeedsPermission,
                format!(
                    "macOS does not let Haltward look in {}. Open System Settings > Privacy & Security > Files & Folders, \
                     allow them for Haltward, and wait a minute.",
                    names(&helper.access.refused)
                ),
            ),
            Some(helper) => (
                GuardState::On,
                format!("Checking new files in {} and shared folders.", names(&helper.access.watching)),
            ),
        };
        Guard { name: shared.name, state, detail }
    }

    /// The helper belongs to the person, so anything in their account can end it. Start it again.
    pub fn keep_helper_running(&self) {
        let user = person(None);
        if self.expects_helper
            && rustix::process::geteuid().is_root()
            && user != 0
            && !lock(&self.helpers).contains_key(&user)
        {
            let domain = format!("gui/{user}");
            for arguments in [
                vec!["bootstrap", &domain, LAUNCH_AGENT],
                vec!["kickstart", &format!("{domain}/org.haltward.notifier")],
            ] {
                let _ = Command::new("/bin/launchctl").args(arguments).output();
            }
        }
    }
}

/// An absolute path without tricks. It is shown to people and compared with others.
fn is_plain(path: &Path) -> bool {
    path.is_absolute() && path.components().all(|part| matches!(part, Component::RootDir | Component::Normal(_)))
}
