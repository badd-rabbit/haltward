//! What Haltward recognises. Starts with the built-in checks and swaps in the threat list when it is ready.

use crate::lock;
use haltward_engine::{DomainList, Engine, HashList};
use haltward_ipc::{Guard, GuardState};
use haltward_pack::{MOST_PACKED, Pack};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

const PUBLIC_KEY: &str = include_str!("../../../rules/threat-pack.pub");
/// Empty until the project has a public home. Then the list never updates by itself.
const LINK: &str = include_str!("../../../rules/threat-pack.url");
const UPDATE_EVERY: u64 = 24 * 3600;
const RETRY_EVERY: u64 = 3600;
/// Anyone on this computer may ask for an update, so asking often must cost nothing.
const ASK_AGAIN: Duration = Duration::from_secs(60);
const OLD_AFTER_DAYS: u64 = 14;

pub struct Source {
    pub key: [u8; 32],
    pub link: Option<String>,
    /// The copy that came with the installer.
    pub bundled: PathBuf,
}

/// Seen from the folder of the service.
#[cfg(target_os = "macos")]
const BUNDLED: &str = "../Resources/threats.pack";
#[cfg(any(target_os = "linux", windows))]
const BUNDLED: &str = "threats.pack";

impl Source {
    pub fn installed() -> Self {
        let beside = std::env::current_exe().unwrap_or_default().with_file_name(BUNDLED);
        Self {
            key: haltward_pack::parse_key(PUBLIC_KEY).unwrap_or_default(),
            link: Some(LINK.trim()).filter(|l| !l.is_empty()).map(Into::into),
            bundled: beside,
        }
    }
}

pub struct Threats {
    source: Source,
    downloaded: PathBuf,
    engine: Mutex<Arc<Engine>>,
    /// The list on disk was tried, so `engine` is no longer about to change.
    settled: AtomicBool,
    sites: RwLock<DomainList>,
    loaded: Mutex<Option<Loaded>>,
    /// When the newest list was last asked for. Held during a download, so only one runs at a time.
    asked: Mutex<Option<Instant>>,
}

#[derive(Clone, Copy)]
struct Loaded {
    number: u64,
    sites: usize,
    fingerprints: usize,
}

#[cfg(unix)]
fn curl() -> PathBuf {
    "/usr/bin/curl".into()
}

#[cfg(windows)]
fn curl() -> PathBuf {
    crate::system::tool("curl.exe")
}

/// Why a download did not work, in words for people.
#[derive(Debug, PartialEq, Eq)]
pub enum FetchError {
    /// The website answered that there is no such file.
    Missing,
    Failed,
}

impl From<FetchError> for String {
    fn from(error: FetchError) -> Self {
        match error {
            FetchError::Missing => "the download is not there. Try again later.",
            FetchError::Failed => "the download did not work. Check your internet connection and try again.",
        }
        .into()
    }
}

/// Only fetches. The signature, not the connection, decides whether the file is trusted.
pub fn fetch(link: &str, to: &Path, most: u64) -> Result<(), FetchError> {
    let output = Command::new(curl())
        .args(["-q", "--proto", if link.starts_with("http://127.0.0.1:") { "=http" } else { "=https" }, "-fsSL"])
        .args(["--user-agent", "haltward", "--max-time", "900", "--max-filesize", &most.to_string()])
        .args(["--write-out", "%{http_code}", "-o"])
        .arg(to)
        .arg(link)
        .output()
        .map_err(|error| {
            eprintln!("{link}: {error}");
            FetchError::Failed
        })?;
    if output.status.success() {
        return Ok(());
    }
    // The exact reason is for the log. It means nothing to most people.
    eprintln!("{link}: {}", String::from_utf8_lossy(&output.stderr).trim());
    Err(if output.stdout == b"404" { FetchError::Missing } else { FetchError::Failed })
}

/// Everything the built-in checks and a threat list recognise in files.
pub fn engine_with(pack: &Pack) -> Result<Engine, String> {
    let rules: Vec<(&str, &str)> = pack.rules.iter().map(|r| (r.name.as_str(), r.text.as_str())).collect();
    Engine::with_pack(&rules, pack.muted.iter().cloned().collect(), HashList::parse(&pack.fingerprints))
        .map_err(|e| e.to_string())
}

impl Threats {
    pub fn new(source: Source, data: &Path) -> Result<Self, String> {
        Ok(Self {
            source,
            downloaded: data.join("threats.pack"),
            engine: Mutex::new(Arc::new(Engine::builtin().map_err(|e| e.to_string())?)),
            settled: AtomicBool::new(false),
            sites: RwLock::default(),
            loaded: Mutex::default(),
            asked: Mutex::default(),
        })
    }

    /// Stays valid while in use, even if a newer list arrives.
    pub fn engine(&self) -> Arc<Engine> {
        Arc::clone(&lock(&self.engine))
    }

    /// Loading takes about a second. Checking files without the list first would only mean checking them twice.
    pub fn wait_until_settled(&self) {
        while !self.settled.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// True for the engine in use, once the list on disk was loaded.
    pub fn is_current(&self, engine: &Arc<Engine>) -> bool {
        self.settled.load(Ordering::SeqCst) && Arc::ptr_eq(engine, &lock(&self.engine))
    }

    pub fn blocks(&self, site: &str) -> bool {
        self.sites.read().unwrap_or_else(PoisonError::into_inner).blocks(site)
    }

    pub fn status(&self) -> Guard {
        let (state, detail) = match *lock(&self.loaded) {
            None => {
                (GuardState::Paused, "Only the built-in checks are active, because there is no threat list.".into())
            }
            Some(Loaded { number, sites, fingerprints }) => {
                let days = crate::now().saturating_sub(number) / 86400;
                let age = match days {
                    0 => "today".into(),
                    1 => "yesterday".into(),
                    days => format!("{days} days ago"),
                };
                let old = if days >= OLD_AFTER_DAYS { " It is getting old." } else { "" };
                (GuardState::On, format!("{sites} websites and {fingerprints} malware fingerprints, made {age}.{old}"))
            }
        };
        Guard { name: "Threat list".into(), state, detail }
    }

    /// Loads the best list on disk, then keeps it fresh.
    pub fn run(&self) {
        let mut found: Vec<Pack> =
            [&self.downloaded, &self.source.bundled].iter().filter_map(|p| self.read(&fs::read(p).ok()?)).collect();
        found.sort_by_key(|pack| pack.number);
        if let Some(pack) = found.pop() {
            drop(found);
            self.adopt(&pack);
        }
        self.settled.store(true, Ordering::SeqCst);
        let Some(link) = &self.source.link else {
            loop {
                std::thread::park();
            }
        };
        // Uses the calendar, because timers stand still while a laptop sleeps.
        let mut next = lock(&self.loaded).map_or(0, |list| list.number + UPDATE_EVERY);
        loop {
            if crate::now() >= next {
                let wait = match self.update(link) {
                    Ok(()) => UPDATE_EVERY,
                    Err(error) => {
                        eprintln!("The threat list was not updated: {error}");
                        RETRY_EVERY
                    }
                };
                next = crate::now() + wait;
            }
            std::thread::sleep(Duration::from_secs(60));
        }
    }

    /// For someone who does not want to wait for the daily check. Returns whether the list changed.
    pub fn update_now(&self) -> Result<bool, String> {
        let link = self.source.link.as_ref().ok_or("this copy does not know where to find one.")?;
        let number = || lock(&self.loaded).map_or(0, |list| list.number);
        let before = number();
        if lock(&self.asked).is_none_or(|when| when.elapsed() >= ASK_AGAIN) {
            self.update(link)?;
        }
        Ok(number() > before)
    }

    fn update(&self, link: &str) -> Result<(), String> {
        let mut asked = lock(&self.asked);
        self.download(link)?;
        *asked = Some(Instant::now());
        Ok(())
    }

    fn download(&self, link: &str) -> Result<(), String> {
        let part = self.downloaded.with_extension("part");
        fetch(link, &part, MOST_PACKED)?;
        let bytes = fs::read(&part).map_err(|e| e.to_string())?;
        let pack = haltward_pack::open(&bytes, &self.source.key).map_err(|e| e.to_string())?;
        let current = lock(&self.loaded).map_or(0, |l| l.number);
        if pack.number > current && self.adopt(&pack) {
            fs::rename(&part, &self.downloaded).map_err(|e| e.to_string())?;
        }
        let _ = fs::remove_file(part);
        Ok(())
    }

    fn read(&self, bytes: &[u8]) -> Option<Pack> {
        haltward_pack::open(bytes, &self.source.key)
            .inspect_err(|error| eprintln!("A threat list was not used: {error}"))
            .ok()
    }

    fn adopt(&self, pack: &Pack) -> bool {
        let fingerprints = HashList::parse(&pack.fingerprints).len();
        let engine = match engine_with(pack) {
            Ok(engine) => engine,
            Err(error) => {
                eprintln!("{error}");
                return false;
            }
        };
        let sites = DomainList::parse(&pack.sites);
        *lock(&self.loaded) = Some(Loaded { number: pack.number, sites: sites.len(), fingerprints });
        *self.sites.write().unwrap_or_else(PoisonError::into_inner) = sites;
        *lock(&self.engine) = Arc::new(engine);
        true
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::io::{Read, Write};

    fn pack(number: u64, site: &str) -> Pack {
        Pack { number, sites: site.into(), fingerprints: "ab".repeat(32), ..Pack::default() }
    }
    /// Serves each answer once, in order. An empty one means that there is no such file.
    pub fn website(answers: Vec<Vec<u8>>) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let link = format!("http://{}/threats.pack", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for body in answers {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = stream.read(&mut [0; 2048]).unwrap();
                let state = if body.is_empty() { "404 Not Found" } else { "200 OK" };
                write!(stream, "HTTP/1.1 {state}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len())
                    .unwrap();
                stream.write_all(&body).unwrap();
            }
        });
        link
    }

    #[test]
    fn only_newer_signed_lists_are_taken() {
        let secret = [3; 32];
        let dir = tempfile::tempdir().unwrap();
        let source = Source { key: haltward_pack::public_key(&secret), link: None, bundled: dir.path().join("none") };
        let threats = Threats::new(source, dir.path()).unwrap();
        assert_eq!(threats.status().state, GuardState::Paused);
        let seal = |pack: &Pack, key: [u8; 32]| haltward_pack::seal(pack, &key).unwrap();
        let mut cut = seal(&pack(30, "cut.test"), secret);
        cut.truncate(100);
        let link = website(vec![
            seal(&pack(10, "first.test"), secret),
            seal(&pack(20, "forged.test"), [4; 32]),
            cut,
            seal(&pack(5, "older.test"), secret),
            seal(&pack(11, "second.test"), secret),
        ]);
        threats.update(&link).unwrap();
        assert!(threats.blocks("www.first.test"));
        assert!(threats.update(&link).is_err());
        assert!(threats.update(&link).is_err());
        threats.update(&link).unwrap();
        assert!(threats.blocks("first.test") && !threats.blocks("older.test") && !threats.blocks("forged.test"));
        threats.update(&link).unwrap();
        assert!(threats.blocks("second.test") && !threats.blocks("first.test"));
        let gone = threats.update(&link).unwrap_err();
        assert!(gone.contains("internet connection") && !gone.contains("curl"), "{gone}");
        assert!(threats.blocks("second.test"));
        let kept = haltward_pack::open(&fs::read(&threats.downloaded).unwrap(), &threats.source.key).unwrap();
        assert_eq!(kept.number, 11);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn the_projects_own_key_is_valid() {
        assert!(haltward_pack::parse_key(PUBLIC_KEY).is_some());
    }
}
