use crate::door::Door;
use crate::files::{Access, Folders, real};
#[cfg(target_os = "macos")]
use crate::helpers::Helpers;
use crate::history::History;
use crate::links::Links;
use crate::quarantine::{Quarantine, open_path, private_folder};
use crate::seen::{Key, Seen};
use crate::threats::{Source, Threats};
use crate::updates::{Channel, Found, Updates};
use crate::{lock, messages, seen, server, system, updates};
use haltward_engine::{Checker, DomainList, Engine, Report, Verdict, analyze_command, analyze_program};
use haltward_ipc::{Event, Guard, GuardState, Request, Response, Status, Switch};
use haltward_platform::{ProcessEvent, ProcessWatcher, StopError, stop};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// One look costs far less on Linux and Windows, so it can look more often.
const LOOK_EVERY: Duration = Duration::from_millis(if cfg!(target_os = "macos") { 25 } else { 15 });
/// The same uncertain thing is mentioned once in this time.
const REPEAT_UNSURE: Duration = Duration::from_secs(600);
const REPEAT_DANGEROUS: Duration = Duration::from_secs(60);
/// Files that passed. See `seen.rs`.
const SEEN: &str = "seen";
const SAVE_SEEN: Duration = Duration::from_secs(300);
const CHECK_HELPER: Duration = Duration::from_secs(30);
pub const TURNED_OFF: &str = "It is turned off.";
const MOST_REMEMBERED: usize = 1000;
const MOST_HISTORY: usize = 500;

pub struct Config {
    /// Where quarantine and history are kept.
    pub data: PathBuf,
    pub socket: PathBuf,
    pub folders: Vec<PathBuf>,
    /// True when a helper in each account is meant to check the folders macOS keeps private.
    pub expects_helper: bool,
    pub links: Option<Links>,
    pub threats: Source,
    pub updates: Option<Channel>,
    /// For tests: only judge programs started by this one, so real programs are never touched.
    pub only_under: Option<u32>,
    /// Windows asks its services to stop in its own way, instead of with a signal.
    pub stop: Option<Stop>,
}

pub struct Stop {
    pub asked: Receiver<()>,
    /// Called once everything is back in order. The program ends right after.
    pub done: Box<dyn FnOnce() + Send>,
}

impl Config {
    pub fn installed() -> Self {
        Self {
            data: system::data(),
            socket: haltward_ipc::SOCKET.into(),
            folders: system::folders(),
            expects_helper: cfg!(target_os = "macos"),
            links: Some(Links::installed()),
            threats: Source::installed(),
            updates: Channel::installed(),
            only_under: None,
            stop: None,
        }
    }
}

/// A file its owner chose to restore. It is not quarantined again while it stays the same.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Allowed {
    pub path: PathBuf,
    pub fingerprint: String,
}

/// Choices that outlive a restart.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Settings {
    pub commands: bool,
    pub files: bool,
    pub links: bool,
    pub updates: bool,
    allowed_sites: Vec<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self { commands: true, files: true, links: true, updates: true, allowed_sites: vec![] }
    }
}

pub struct Service {
    pub data: PathBuf,
    pub settings: Mutex<Settings>,
    allowed_sites: Mutex<DomainList>,
    pub threats: Threats,
    updates: Option<Updates>,
    /// Set before the service ends, so no guard starts something new.
    pub stopping: AtomicBool,
    pub links: Mutex<Guard>,
    links_thread: Mutex<Option<std::thread::Thread>>,
    pub quarantine: Quarantine,
    #[cfg(target_os = "macos")]
    pub helpers: Mutex<Helpers>,
    #[cfg(target_os = "macos")]
    pub expects_helper: bool,
    history: Mutex<History>,
    allowed: Mutex<Vec<Allowed>>,
    seen: Mutex<Seen>,
    listeners: Mutex<Vec<(u32, SyncSender<Event>)>>,
    mentioned: Mutex<HashMap<String, Instant>>,
    since: u64,
    commands: Mutex<Guard>,
    pub files: Mutex<Guard>,
}

/// Runs the service until the computer stops it.
pub fn run(config: Config) -> Result<(), String> {
    let say = |error: io::Error| error.to_string();
    private_folder().recursive(true).create(&config.data).map_err(say)?;
    #[cfg(windows)]
    if config.data == system::data() {
        system::protect(&config.data).map_err(say)?;
    }
    let quarantine = Quarantine::open(&config.data.join("quarantine")).map_err(say)?;
    let guard = |name: &str| {
        Mutex::new(Guard { name: name.into(), state: GuardState::Failed, detail: "It has not started yet.".into() })
    };
    let allowed = fs::read(config.data.join("allowed.json")).ok().and_then(|b| serde_json::from_slice(&b).ok());
    let settings: Settings = fs::read(config.data.join("settings.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let has_links = config.links.is_some();
    let service = Arc::new(Service {
        history: Mutex::new(History::open(&config.data)),
        allowed: Mutex::new(allowed.unwrap_or_default()),
        seen: Mutex::new(Seen::open(&config.data.join(SEEN))),
        listeners: Mutex::default(),
        mentioned: Mutex::default(),
        since: crate::now(),
        allowed_sites: Mutex::new(DomainList::parse(&settings.allowed_sites.join("\n"))),
        settings: Mutex::new(settings),
        threats: Threats::new(config.threats, &config.data)?,
        updates: config.updates.map(|channel| Updates::new(channel, &config.data)),
        stopping: AtomicBool::new(false),
        links: guard("Links"),
        links_thread: Mutex::default(),
        commands: guard("Commands"),
        files: guard("Files"),
        data: config.data,
        #[cfg(target_os = "macos")]
        helpers: Mutex::default(),
        #[cfg(target_os = "macos")]
        expects_helper: config.expects_helper,
        quarantine,
    });

    if !has_links {
        *lock(&service.links) =
            Guard { name: "Links".into(), state: GuardState::Paused, detail: "Not part of this test.".into() };
    }

    let listener = Door::open(&config.socket).map_err(say)?;
    let leave = {
        let (service, links) = (Arc::clone(&service), config.links.clone());
        move || {
            service.stopping.store(true, Ordering::SeqCst);
            service.save_seen();
            // The watchdog would do this too, but a few seconds later.
            if let Some(Err(error)) = links.as_ref().map(|links| links.restore(&service.data)) {
                eprintln!("The DNS settings could not be restored: {error}");
            }
        }
    };
    let on_stop = leave.clone();
    match config.stop {
        None => ctrlc::set_handler(move || {
            on_stop();
            std::process::exit(0);
        })
        .map_err(|e| e.to_string())?,
        Some(Stop { asked, done }) => {
            let wait = move || {
                if asked.recv().is_ok() {
                    on_stop();
                    done();
                    std::process::exit(0);
                }
            };
            std::thread::Builder::new().spawn(wait).map_err(say)?;
        }
    }
    let commands = Arc::clone(&service);
    let start = |name: &str, work: Box<dyn FnOnce() + Send>| {
        let leave = leave.clone();
        std::thread::Builder::new()
            .name(name.into())
            .spawn(move || {
                // A guard that fails must not fail silently. End the service, and the system starts a fresh one.
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work));
                eprintln!("A guard stopped unexpectedly. Restarting.");
                leave();
                std::process::exit(1);
            })
            .map_err(say)
    };
    start("commands", Box::new(move || commands.guard_commands(config.only_under)))?;
    let files = Arc::clone(&service);
    start("files", Box::new(move || files.guard_files(config.folders)))?;
    let threats = Arc::clone(&service);
    start("threats", Box::new(move || threats.threats.run()))?;
    if service.updates.is_some() {
        let updates = Arc::clone(&service);
        start("updates", Box::new(move || updates.keep_updated()))?;
    }
    if let Some(links) = config.links {
        let guard = Arc::clone(&service);
        let thread = start("links", Box::new(move || guard.guard_links(&links)))?;
        *lock(&service.links_thread) = Some(thread.thread().clone());
    }
    server::serve(&listener, &service);
    Ok(())
}

impl Service {
    pub fn answer(&self, request: Request, user: u32) -> Response {
        match request {
            Request::Status => Response::Status(Status {
                version: env!("CARGO_PKG_VERSION").into(),
                since: self.since,
                guards: [
                    lock(&self.commands).clone(),
                    self.files_status(user),
                    lock(&self.links).clone(),
                    self.threats.status(),
                ]
                .into_iter()
                .chain(self.updates.as_ref().map(|updates| updates.status(lock(&self.settings).updates)))
                .collect(),
                found: lock(&self.history).found(user),
            }),
            Request::History { limit } => Response::History(lock(&self.history).recent(limit.min(MOST_HISTORY), user)),
            Request::Quarantine => Response::Quarantine(self.quarantine.list(user)),
            // These weaken protection. Restoring also trusts the file from then on. Malware running as this
            // user must not be able to ask for it, so it takes the administrator, or whoever runs a test copy.
            Request::Restore { .. } | Request::Switch { .. } | Request::AllowSite { .. }
                if user != 0 && user != system::me() =>
            {
                Response::Error("That needs an administrator password.".into())
            }
            Request::Switch { guard, on } => {
                self.change_settings(|settings| match guard {
                    Switch::Commands => settings.commands = on,
                    Switch::Files => settings.files = on,
                    Switch::Links => settings.links = on,
                    Switch::Updates => settings.updates = on,
                });
                let what = match guard {
                    Switch::Commands => "Commands",
                    Switch::Files => "Files",
                    Switch::Links => "Links",
                    Switch::Updates => {
                        let word =
                            if on { "installs new versions by itself again" } else { "no longer updates itself" };
                        return Response::Done(format!("Haltward {word}."));
                    }
                };
                Response::Done(format!("{what} are {}.", if on { "checked again" } else { "no longer checked" }))
            }
            Request::Typed { command } => {
                let report = analyze_command(&command);
                if report.verdict() == Verdict::Dangerous
                    && self.is_news(format!("{user} typed {command}"), REPEAT_DANGEROUS)
                {
                    // The terminal has already said so.
                    self.record(&messages::command_prevented(&report, &command, user), false);
                }
                Response::Done(String::new())
            }
            Request::UpdateThreats => match self.threats.update_now() {
                Ok(true) => Response::Done("Haltward now uses the newest threat list.".into()),
                Ok(false) => Response::Done("You already have the newest threat list.".into()),
                Err(error) => Response::Error(format!("The threat list was not updated: {error}")),
            },
            Request::Update => match self.updates.as_ref().map(Updates::update_now) {
                None => Response::Error("This copy of Haltward cannot update itself.".into()),
                Some(Ok(Found::Installing(version))) => Response::Done(format!(
                    "Haltward {version} is being installed. The guard is back in about a minute."
                )),
                Some(Ok(Found::NothingNewer)) => Response::Done("You already have the newest version.".into()),
                Some(Ok(Found::NothingYet)) => {
                    Response::Done("No new version has been published yet. You don't need to do anything.".into())
                }
                Some(Err(error)) => Response::Error(format!("Haltward was not updated: {error}")),
            },
            Request::AllowSite { site } => {
                let site = site.trim().trim_end_matches('.').to_ascii_lowercase();
                let usual = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_');
                if site.len() > 253 || !site.chars().all(usual) || DomainList::parse(&site).is_empty() {
                    return Response::Error("Give just the website name, such as example.com.".into());
                }
                self.change_settings(|settings| {
                    if !settings.allowed_sites.contains(&site) {
                        settings.allowed_sites.push(site.clone());
                    }
                });
                Response::Done(format!("{site} will not be blocked again."))
            }
            Request::Restore { id } => {
                #[cfg(target_os = "macos")]
                if let Some((held, file)) = self.quarantine.open_copy(&id) {
                    return self.restore_by_helper(held, file);
                }
                // Held through the move, so the file guard cannot see the file before it is allowed.
                let mut allowed = lock(&self.allowed);
                match self.quarantine.restore(&id, user) {
                    Ok(held) => {
                        allowed.push(Allowed { path: held.original.clone(), fingerprint: held.fingerprint });
                        self.save_allowed(&allowed);
                        Response::Done(format!("Restored to {}.", held.original.display()))
                    }
                    Err(error) => Response::Error(format!("The file was not restored because {error}.")),
                }
            }
            Request::Delete { id } => match self.quarantine.delete(&id, user) {
                Ok(_) => Response::Done("Deleted.".into()),
                Err(error) => Response::Error(format!("The file was not deleted because {error}.")),
            },
            Request::Watch | Request::Helper => Response::Error("That needs its own connection.".into()),
        }
    }

    fn keep_updated(&self) {
        let Some(updates) = &self.updates else { return };
        // Not at once: an update may just be finishing, and starting up is busy enough.
        let mut next = crate::now() + updates::FIRST_LOOK;
        loop {
            std::thread::sleep(Duration::from_secs(60));
            if crate::now() < next || !lock(&self.settings).updates {
                continue;
            }
            let wait = match updates.update() {
                Ok(_) => updates::LOOK_EVERY,
                Err(error) => {
                    eprintln!("Haltward was not updated: {error}");
                    updates::RETRY_EVERY
                }
            };
            next = crate::now() + wait;
        }
    }

    pub fn subscribe(&self, user: u32) -> Receiver<Event> {
        let (sender, receiver) = sync_channel(64);
        lock(&self.listeners).push((user, sender));
        receiver
    }

    pub fn site_is_allowed(&self, site: &str) -> bool {
        lock(&self.allowed_sites).blocks(site)
    }

    fn change_settings(&self, change: impl FnOnce(&mut Settings)) {
        let mut settings = lock(&self.settings);
        change(&mut settings);
        *lock(&self.allowed_sites) = DomainList::parse(&settings.allowed_sites.join("\n"));
        self.save("settings.json", &*settings);
        if let Some(thread) = &*lock(&self.links_thread) {
            thread.unpark();
        }
    }

    #[cfg(target_os = "macos")]
    pub fn allow_file(&self, file: Allowed) {
        let mut allowed = lock(&self.allowed);
        allowed.push(file);
        self.save_allowed(&allowed);
    }

    fn save_allowed(&self, allowed: &[Allowed]) {
        self.save("allowed.json", allowed);
    }

    fn save(&self, name: &str, value: &(impl Serialize + ?Sized)) {
        let path = self.data.join(name);
        let fresh = path.with_extension("new");
        let saved = serde_json::to_vec(value).map_err(io::Error::from).and_then(|b| fs::write(&fresh, b));
        if let Err(error) = saved.and_then(|()| fs::rename(&fresh, &path)) {
            eprintln!("{name} could not be saved: {error}");
        }
    }

    fn save_seen(&self) {
        let changes = lock(&self.seen).take_changes();
        if let Some(Err(error)) = changes.map(|bytes| seen::save(&self.data.join(SEEN), &bytes)) {
            eprintln!("{SEEN} could not be saved: {error}");
        }
    }

    /// Checks an open file, unless it passed before in this very state. Returns nothing when there is no more to do.
    /// `must_read` is for files that may have changed without looking different.
    pub fn check(
        &self,
        engine: &Arc<Engine>,
        checker: &mut Checker<'_>,
        file: &File,
        #[cfg(windows)] path: &Path,
        must_read: bool,
    ) -> Option<Report> {
        let key = || Key::of(file).ok();
        let before = key()?;
        // While a new list takes over, one more file may still be checked with the old one.
        let is_current = self.threats.is_current(engine);
        if is_current
            && !must_read
            && let Some(start) = lock(&self.seen).find(engine.rules_id(), before)
            && !engine.may_know(start)
        {
            return None;
        }
        #[cfg(unix)]
        let report = checker.scan_open(file).ok()?;
        #[cfg(windows)]
        let report = checker.scan_open(file, path).ok()?;
        if !report.findings.is_empty() {
            return Some(report);
        }
        // A file that changed meanwhile was not fully checked.
        if let Some(start) = report.fingerprint_start.filter(|_| is_current && key() == Some(before)) {
            lock(&self.seen).add(engine.rules_id(), before, start);
        }
        None
    }

    pub fn record(&self, event: &Event, announce: bool) {
        if let Err(error) = lock(&self.history).add(event) {
            eprintln!("History could not be saved: {error}");
        }
        if announce {
            lock(&self.listeners).retain(|(user, sender)| {
                (*user != 0 && *user != event.user)
                    || !matches!(sender.try_send(event.clone()), Err(TrySendError::Disconnected(_)))
            });
        }
    }

    /// True the first time something is mentioned within `period`.
    pub fn is_news(&self, key: String, period: Duration) -> bool {
        let mut mentioned = lock(&self.mentioned);
        if mentioned.len() >= MOST_REMEMBERED {
            mentioned.retain(|_, when| when.elapsed() < REPEAT_DANGEROUS);
            if mentioned.len() >= MOST_REMEMBERED {
                mentioned.clear();
            }
        }
        let news = mentioned.get(&key).is_none_or(|when| when.elapsed() >= period);
        if news {
            mentioned.insert(key, Instant::now());
        }
        news
    }

    fn guard_commands(&self, only_under: Option<u32>) {
        let set = |state, detail: &str| {
            let mut guard = lock(&self.commands);
            guard.state = state;
            guard.detail = detail.into();
        };
        let mut watcher = match ProcessWatcher::new() {
            Ok(watcher) => watcher,
            Err(error) => {
                // Leaving ends the service, and the system tries again.
                eprintln!("{error}");
                return;
            }
        };
        let mut resting = false;
        let mut family: HashSet<u32> = only_under.into_iter().collect();
        loop {
            match watcher.poll() {
                Ok(mut events) => {
                    let rest = !lock(&self.settings).commands;
                    if rest {
                        set(GuardState::Off, TURNED_OFF);
                    } else {
                        set(GuardState::On, "Watching commands as they start.");
                    }
                    // What started while it was off is not judged afterwards.
                    let skip = rest || std::mem::replace(&mut resting, rest);
                    resting = rest;
                    events.sort_by_key(|e| (e.start_time, e.pid));
                    let mut ended = HashSet::new();
                    for event in events {
                        if only_under.is_some() {
                            if !event.parent.is_some_and(|p| family.contains(&p)) {
                                continue;
                            }
                            family.insert(event.pid);
                        }
                        if !skip && !ended.contains(&event.pid) {
                            self.judge_command(&event, &mut watcher, &mut ended);
                        }
                    }
                }
                Err(error) => set(GuardState::Failed, &error.to_string()),
            }
            std::thread::sleep(LOOK_EVERY);
        }
    }

    fn judge_command(&self, event: &ProcessEvent, watcher: &mut ProcessWatcher, ended: &mut HashSet<u32>) {
        let mut pipeline = vec![];
        let (report, joined) = analyze_program(&event.argv, || {
            pipeline = watcher.pipeline_of(event);
            pipeline.iter().map(|p| p.argv.clone()).collect()
        });
        let programs = if joined { pipeline } else { vec![event.clone()] };
        let command = programs.iter().map(|p| p.argv.join(" ")).collect::<Vec<_>>().join(" | ");
        if report.verdict() == Verdict::Clear {
            return;
        }
        #[cfg(unix)]
        let user = person(event.user);
        // Finding out takes a moment on Windows, so only do it now.
        #[cfg(windows)]
        let user = person(haltward_platform::person_running(event.pid));
        match report.verdict() {
            Verdict::Clear => {}
            Verdict::Unsure => {
                if self.is_news(format!("{user} {command}"), REPEAT_UNSURE) {
                    self.record(&messages::command_noticed(&report, &command, user), true);
                }
            }
            Verdict::Dangerous => {
                let mut failure = None;
                let before = ended.len();
                for program in &programs {
                    match stop(program.pid, program.start_time) {
                        Ok(pids) => ended.extend(pids),
                        // The reader of a pipe matters most, so keep its reason.
                        Err(error) => failure = Some(error),
                    }
                }
                // Something that ended by itself while another part was stopped is not a failure.
                let event = match failure {
                    Some(error) if ended.len() == before || error != StopError::Gone => {
                        messages::command_not_stopped(&report, &command, &error.to_string(), user)
                    }
                    _ => messages::command_stopped(&report, &command, user),
                };
                let news = self.is_news(format!("{user} {:?} {command}", event.outcome), REPEAT_DANGEROUS);
                self.record(&event, news);
            }
        }
    }

    fn guard_files(&self, folders: Vec<PathBuf>) {
        #[cfg(windows)]
        let follows_people = self.data == system::data();
        let mut folders = match Folders::new(folders, Some(self.quarantine.folder().to_path_buf())) {
            Ok(folders) => folders,
            Err(error) => {
                eprintln!("{error}");
                return;
            }
        };
        self.threats.wait_until_settled();
        let mut checked_helper = Instant::now();
        let mut saved = Instant::now();
        let mut missed = false;
        loop {
            let engine = self.threats.engine();
            let mut checker = engine.checker();
            // A new threat list may recognise files that passed before.
            while Arc::ptr_eq(&engine, &self.threats.engine()) {
                if !lock(&self.settings).files {
                    missed |= folders.next().is_some();
                    // Known before it is turned on again, so it never looks broken for a moment.
                    self.show_access(folders.access());
                    continue;
                }
                if std::mem::take(&mut missed) {
                    folders.check_again();
                }
                if let Some(path) = folders.next() {
                    self.check_shared_file(&engine, &mut checker, &path, folders.must_read());
                } else {
                    self.show_access(folders.access());
                }
                if checked_helper.elapsed() >= CHECK_HELPER {
                    checked_helper = Instant::now();
                    #[cfg(target_os = "macos")]
                    self.keep_helper_running();
                    #[cfg(windows)]
                    if follows_people {
                        folders.replace(system::folders());
                    }
                }
                if saved.elapsed() >= SAVE_SEEN {
                    saved = Instant::now();
                    self.save_seen();
                }
            }
            folders.check_again();
        }
    }

    fn check_shared_file(&self, engine: &Arc<Engine>, checker: &mut Checker<'_>, path: &Path, must_read: bool) {
        let real = real(path);
        // Already gone, or not an ordinary file.
        let Some(file) = real.as_deref().and_then(|path| open_path(path).ok()) else { return };
        #[cfg(unix)]
        let (report, owner) = {
            use std::os::unix::fs::MetadataExt;
            (self.check(engine, checker, &file, must_read), file.metadata().ok().map(|info| info.uid()))
        };
        // Windows often names a group as the owner, so tell the person at the screen.
        #[cfg(windows)]
        let (report, owner) = (self.check(engine, checker, &file, path, must_read), None);
        let Some(report) = report else { return };
        let user = person(owner);
        // Windows cannot take away a file that is open here.
        drop(file);
        self.judge_file(path, real.as_deref(), &report, user, |fingerprint| {
            let held = self.quarantine.hold(path, fingerprint, messages::reason(&report));
            // A file that has gone by itself needs no message.
            held.map(drop).map_err(|error| path.exists().then(|| error.to_string()))
        });
    }

    fn show_access(&self, access: &Access) {
        let mut guard = lock(&self.files);
        (guard.state, guard.detail) = if access.refused.is_empty() {
            (
                GuardState::On,
                match access.watching.len() {
                    1 => "Watching 1 folder for new files.".into(),
                    count => format!("Watching {count} folders for new files."),
                },
            )
        } else {
            let refused: Vec<String> = access.refused.iter().map(|p| p.display().to_string()).collect();
            (GuardState::NeedsPermission, format!("{} {}.", system::REFUSED, refused.join(", ")))
        };
    }

    /// `real` is compared with files people restored, because a folder can have more than one name. `hold` takes
    /// the file away. It fails with a reason, or without one when the file has gone by itself.
    pub fn judge_file(
        &self,
        path: &Path,
        real: Option<&Path>,
        report: &Report,
        user: u32,
        hold: impl FnOnce(&str) -> Result<(), Option<String>>,
    ) {
        if report.verdict() == Verdict::Clear {
            return;
        }
        let Some(fingerprint) = report.fingerprint.as_deref() else { return };
        if lock(&self.allowed).iter().any(|a| Some(a.path.as_path()) == real && a.fingerprint == fingerprint) {
            return;
        }
        let is_news = || self.is_news(format!("{fingerprint} {}", path.display()), REPEAT_UNSURE);
        if report.verdict() == Verdict::Unsure {
            if is_news() {
                self.record(&messages::file_noticed(report, path, user), true);
            }
            return;
        }
        match hold(fingerprint) {
            Ok(()) => self.record(&messages::file_held(report, path, user), true),
            Err(Some(why)) if is_news() => {
                self.record(&messages::file_not_held(report, path, &why, user), true);
            }
            Err(_) => {}
        }
    }
}

/// Who should hear about it. Things done as root concern whoever is using the computer.
pub fn person(user: Option<u32>) -> u32 {
    match user {
        Some(user) if user != 0 => user,
        // With nobody there, it belongs to whoever runs this service: root, or the person trying it out.
        _ => Some(system::person_at_the_screen()).filter(|user| *user != 0).unwrap_or_else(system::me),
    }
}
