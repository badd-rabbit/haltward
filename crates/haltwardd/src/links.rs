//! Runs the DNS guard, and steps aside whenever it could get in the way.

use crate::service::{Service, TURNED_OFF};
use crate::{lock, messages};
use haltward_dns::{FileNetwork, Health, LOCAL, Network, Resolver, State, Takeover, is_alive};
use haltward_ipc::GuardState;
use haltward_platform::SystemNetwork;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

const LOOK_EVERY: Duration = Duration::from_secs(5);
const STEP_ASIDE: Duration = Duration::from_secs(60);
/// Always blocked, so anyone can see the guard work without visiting a bad website.
/// Not `.invalid`: Linux answers those names by itself, so the guard would never see them.
const PRACTICE_SITE: &str = "blocked.haltward.test";

/// Where the DNS settings live: the real computer, or a file in tests.
#[derive(Clone)]
pub struct Links {
    pub listen: SocketAddr,
    pub pretend: Option<PathBuf>,
}

impl Links {
    pub fn installed() -> Self {
        Self { listen: SocketAddr::new(LOCAL.parse().unwrap_or([127, 0, 0, 1].into()), 53), pretend: None }
    }

    fn takeover(&self, data: &Path) -> Takeover<Box<dyn Network>> {
        let network: Box<dyn Network> = match &self.pretend {
            Some(file) => Box::new(FileNetwork(file.clone())),
            None => Box::new(SystemNetwork),
        };
        Takeover::new(network, data)
    }

    /// Puts the DNS settings back. Returns how many connections could not be reached.
    pub fn restore(&self, data: &Path) -> io::Result<usize> {
        let takeover = self.takeover(data);
        let left = if data.exists() { takeover.restore()? } else { 0 };
        // Someone may have deleted Haltward's folder, and its notes with it. Leave other programs' settings alone.
        if is_alive(self.listen) || std::net::UdpSocket::bind(self.listen).is_ok() {
            takeover.restore_without_notes()?;
        }
        Ok(left)
    }

    /// Runs as its own program, so it survives when the service does not.
    pub fn watch_over(&self, data: &Path) -> ! {
        let takeover = self.takeover(data);
        loop {
            std::thread::sleep(Duration::from_secs(2));
            if self.pretend.is_none() && was_deleted() {
                match self.restore(data) {
                    Ok(_) => finish_removal(),
                    Err(error) => eprintln!("The DNS settings could not be restored yet: {error}"),
                }
                continue;
            }
            // Ask twice, because one lost answer is not a crash.
            if (takeover.is_active() || !data.exists()) && !is_alive(self.listen) {
                std::thread::sleep(Duration::from_millis(500));
                if !is_alive(self.listen) {
                    match self.restore(data) {
                        Ok(_) => eprintln!("The service stopped answering, so the DNS settings were restored."),
                        Err(error) => eprintln!("The DNS settings could not be restored yet: {error}"),
                    }
                }
            }
        }
    }
}

/// True when someone put the app in the Trash instead of uninstalling it.
fn was_deleted() -> bool {
    let gone = || {
        std::env::current_exe().is_ok_and(|program| {
            // Linux adds this when the file was replaced, which every update does.
            let program = program.to_string_lossy();
            !Path::new(program.strip_suffix(" (deleted)").unwrap_or(&program)).exists()
        })
    };
    // Ask twice, in case a new version is being moved into place.
    gone() && {
        std::thread::sleep(Duration::from_secs(1));
        gone()
    }
}

/// Removes what a deleted app leaves behind, so nothing fails to start at every restart. Never returns
/// when it works, because the last step ends this program. The installer creates these paths.
#[cfg(target_os = "macos")]
fn finish_removal() {
    let launchctl = |target: &str| {
        let _ = std::process::Command::new("/bin/launchctl").args(["bootout", target]).output();
    };
    let person = std::fs::metadata("/dev/console").map(|info| std::os::unix::fs::MetadataExt::uid(&info));
    launchctl("system/org.haltward.guard");
    let person = person.unwrap_or(0);
    launchctl(&format!("gui/{person}/org.haltward.notifier"));
    launchctl(&format!("gui/{person}/org.haltward.window"));
    for left in [
        "/Library/LaunchDaemons/org.haltward.guard.plist",
        "/Library/LaunchAgents/org.haltward.notifier.plist",
        "/Library/LaunchAgents/org.haltward.window.plist",
        "/Library/LaunchDaemons/org.haltward.watchdog.plist",
    ] {
        let _ = std::fs::remove_file(left);
    }
    let _ = std::fs::remove_dir_all("/Library/Application Support/Haltward/Haltward.app");
    let command = Path::new("/usr/local/bin/haltward");
    let ours = std::fs::read_link(command).is_ok_and(|to| to.starts_with("/Library/Application Support/Haltward"));
    if ours && !command.exists() {
        let _ = std::fs::remove_file(command);
    }
    launchctl("system/org.haltward.watchdog");
}

/// The package manager knows the remaining files. Here it is enough that nothing starts again.
#[cfg(target_os = "linux")]
fn finish_removal() {
    for unit in ["haltward.service", "haltward-watchdog.service"] {
        let _ = std::process::Command::new("/usr/bin/systemctl").args(["disable", "--now", unit]).output();
    }
}

/// Windows does not let anyone delete a program that runs, so there is nothing to finish.
#[cfg(windows)]
fn finish_removal() {}

impl Service {
    pub fn guard_links(self: &Arc<Self>, links: &Links) {
        let mut takeover = links.takeover(&self.data);
        let mut resolver = None;
        let mut not_before = Instant::now();
        loop {
            if !self.data.exists() || was_deleted() {
                eprintln!("Haltward's files were deleted. Restoring the DNS settings.");
                self.stopping.store(true, Ordering::SeqCst);
                match links.restore(&self.data) {
                    // If only the data is gone, the system starts the service again and it makes a new folder.
                    Ok(_) => std::process::exit(1),
                    Err(error) => eprintln!("The DNS settings could not be restored yet: {error}"),
                }
            }
            let wait = if !lock(&self.settings).links {
                self.step_aside(&takeover, TURNED_OFF);
                LOOK_EVERY
            } else if Instant::now() < not_before {
                LOOK_EVERY
            } else {
                if resolver.is_none() {
                    resolver = self.start_resolver(links.listen);
                }
                match &resolver {
                    None => {
                        self.step_aside(&takeover, "Another app on this computer already handles website lookups.");
                        STEP_ASIDE
                    }
                    Some(running) if running.health() == Health::Failing => {
                        running.forget_failures();
                        self.step_aside(&takeover, NO_ANSWER);
                        not_before = Instant::now() + STEP_ASIDE;
                        LOOK_EVERY
                    }
                    Some(running) => {
                        self.follow_network(&mut takeover, running);
                        LOOK_EVERY
                    }
                }
            };
            // Wakes early when someone changes a setting.
            std::thread::park_timeout(wait);
        }
    }

    fn follow_network(&self, takeover: &mut Takeover<Box<dyn Network>>, resolver: &Resolver) {
        let step = takeover.step(|servers, check| {
            resolver.use_upstreams(servers);
            !check || (resolver.can_reach_upstream() && !self.stopping.load(Ordering::SeqCst))
        });
        let (state, detail) = match step {
            Ok(State::On) => (GuardState::On, "Checking the websites every app opens.".into()),
            Ok(State::Offline) => (GuardState::On, "Waiting for a connection.".into()),
            Ok(State::Vpn) => (GuardState::Paused, "Your VPN handles website lookups right now.".into()),
            Ok(State::OtherResolver) => {
                (GuardState::Paused, "Another app on this computer already handles website lookups.".into())
            }
            Ok(State::NoAnswer) => (GuardState::Paused, NO_ANSWER.into()),
            Ok(State::Contested) => {
                (GuardState::Paused, "Another app keeps changing the DNS settings, so Haltward left them alone.".into())
            }
            Err(error) if error.kind() == io::ErrorKind::Unsupported => {
                return self.step_aside(takeover, &error.to_string());
            }
            Err(error) => (GuardState::Failed, format!("The DNS settings could not be changed. {error}")),
        };
        self.show_links(state, detail);
    }

    fn step_aside(&self, takeover: &Takeover<Box<dyn Network>>, why: &str) {
        match if takeover.is_active() { takeover.restore() } else { Ok(0) } {
            Ok(_) => {
                let state = if why == TURNED_OFF { GuardState::Off } else { GuardState::Paused };
                self.show_links(state, why.into());
            }
            Err(error) => {
                self.show_links(GuardState::Failed, format!("The DNS settings could not be restored. {error}"));
            }
        }
    }

    fn show_links(&self, state: GuardState, detail: String) {
        let mut guard = lock(&self.links);
        (guard.state, guard.detail) = (state, detail);
    }

    fn start_resolver(self: &Arc<Self>, listen: SocketAddr) -> Option<Resolver> {
        let service = Arc::clone(self);
        let blocks = move |site: &str| {
            let blocked = site == PRACTICE_SITE || (service.threats.blocks(site) && !service.site_is_allowed(site));
            if blocked {
                service.note_blocked_site(site);
            }
            blocked
        };
        Resolver::start(listen, Box::new(blocks)).inspect_err(|error| eprintln!("Links guard: {error}")).ok()
    }

    fn note_blocked_site(&self, site: &str) {
        let event = messages::site_blocked(site, crate::service::person(None));
        if self.is_news(format!("site {site}"), Duration::from_secs(600)) {
            self.record(&event, true);
        }
    }
}

const NO_ANSWER: &str = "Your network's usual DNS does not answer, so Haltward is keeping out of the way.";
