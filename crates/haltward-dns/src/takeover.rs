//! Points the computer at Haltward's resolver, and always knows the way back.
//!
//! The old settings are on disk before anything changes. The service and the watchdog share that
//! file, so either can restore them, and a lock keeps them from doing it at the same time.

use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const LOCAL: &str = "127.0.0.1";
const TUG_OF_WAR: usize = 3;
const TUG_PERIOD: Duration = Duration::from_secs(600);

/// The connection in use right now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Active {
    Offline,
    Vpn,
    Connected {
        id: String,
        /// Servers someone typed in. Empty means the network chooses.
        manual: Vec<String>,
        /// Servers the network offers.
        automatic: Vec<String>,
    },
}

/// Reads and changes the computer's DNS settings.
pub trait Network {
    fn active(&self) -> io::Result<Active>;
    /// The typed-in servers of a connection, or `None` if it is not there at the moment.
    fn manual(&self, id: &str) -> io::Result<Option<Vec<String>>>;
    /// Empty means the network chooses.
    fn set(&self, id: &str, servers: &[String]) -> io::Result<()>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    On,
    Offline,
    Vpn,
    /// The computer already uses another local resolver.
    OtherResolver,
    /// The usual servers do not answer, so Haltward keeps out of the way.
    NoAnswer,
    /// Something else keeps changing the settings back.
    Contested,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Saved {
    id: String,
    servers: Vec<String>,
}

pub struct Takeover<N> {
    network: N,
    folder: PathBuf,
    changed_by_others: Vec<Instant>,
}

impl<N: Network> Takeover<N> {
    pub fn new(network: N, folder: &Path) -> Self {
        Self { network, folder: folder.into(), changed_by_others: vec![] }
    }

    /// Only call this while Haltward's own resolver holds the local address.
    ///
    /// Brings the settings in line with the current connection. `ready` receives the usual servers and,
    /// when its second argument is true, says whether they answer. Nothing is taken over unless they do.
    pub fn step(&mut self, ready: impl Fn(&[SocketAddr], bool) -> bool) -> io::Result<State> {
        let _lock = self.lock()?;
        let mut saved = self.saved()?;
        let (id, manual, automatic) = match self.network.active()? {
            // The settings belong to the next connection as much as the last, so leave them.
            Active::Offline => return Ok(State::Offline),
            Active::Vpn => {
                self.release(saved, |_| true)?;
                return Ok(State::Vpn);
            }
            Active::Connected { id, manual, automatic } => (id, manual, automatic),
        };
        if saved.iter().any(|s| s.id != id) {
            saved = self.release(saved, |s| s.id != id)?;
        }

        let ours = manual == [LOCAL];
        let known = saved.iter().position(|s| s.id == id);
        let original = match (ours, known) {
            (true, Some(at)) => saved[at].servers.clone(),
            // Haltward answers here, so the setting was its own and the notes were lost. The network's own
            // servers are the safe choice to go back to.
            (true, None) => {
                saved.push(Saved { id: id.clone(), servers: vec![] });
                self.save(&saved)?;
                vec![]
            }
            (false, known) => {
                if let Some(at) = known {
                    // Someone changed it since. Their choice is the new original.
                    saved.remove(at);
                    self.save(&saved)?;
                    self.changed_by_others.push(Instant::now());
                }
                self.changed_by_others.retain(|when| when.elapsed() < TUG_PERIOD);
                if self.changed_by_others.len() >= TUG_OF_WAR {
                    return Ok(State::Contested);
                }
                manual
            }
        };
        let upstreams = addresses(if original.is_empty() { &automatic } else { &original });
        if upstreams.iter().any(|a| a.ip().is_loopback() && a.port() == 53) {
            return Ok(State::OtherResolver);
        }
        if ours {
            // Already in place. An empty list means the network is still introducing itself.
            if !upstreams.is_empty() {
                ready(&upstreams, false);
            }
            return Ok(State::On);
        }
        if upstreams.is_empty() || !ready(&upstreams, true) {
            return Ok(State::NoAnswer);
        }
        saved.push(Saved { id: id.clone(), servers: original });
        self.save(&saved)?;
        self.network.set(&id, &[LOCAL.into()])?;
        Ok(State::On)
    }

    /// Puts every setting back. Returns how many could not be reached and stay saved for later.
    pub fn restore(&self) -> io::Result<usize> {
        let _lock = self.lock()?;
        Ok(self.release(self.saved()?, |_| true)?.len())
    }

    /// For when the notes are gone: hands the current connection back to its network's own servers.
    /// Only call this when no other program answers at the local address.
    pub fn restore_without_notes(&self) -> io::Result<()> {
        match self.network.active()? {
            Active::Connected { id, manual, .. } if manual == [LOCAL] => self.network.set(&id, &[]),
            _ => Ok(()),
        }
    }

    pub fn is_active(&self) -> bool {
        // If the file cannot be read, assume there is something to restore.
        self.saved().map_or(true, |saved| !saved.is_empty())
    }

    fn release(&self, saved: Vec<Saved>, which: impl Fn(&Saved) -> bool) -> io::Result<Vec<Saved>> {
        let mut kept = vec![];
        let mut problem = None;
        for item in saved {
            if !which(&item) {
                kept.push(item);
                continue;
            }
            let result = match self.network.manual(&item.id) {
                Ok(Some(now)) if now == [LOCAL] => self.network.set(&item.id, &item.servers).map(|()| true),
                // Changed by someone since. Leave their choice alone.
                Ok(Some(_)) => Ok(true),
                Ok(None) => Ok(false),
                Err(error) => Err(error),
            };
            match result {
                Ok(true) => {}
                Ok(false) => kept.push(item),
                Err(error) => {
                    kept.push(item);
                    problem = Some(error);
                }
            }
        }
        self.save(&kept)?;
        problem.map_or(Ok(kept), Err)
    }

    fn saved(&self) -> io::Result<Vec<Saved>> {
        match fs::read(self.folder.join("dns-before.json")) {
            Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(vec![]),
            Err(error) => Err(error),
        }
    }

    fn save(&self, saved: &[Saved]) -> io::Result<()> {
        let path = self.folder.join("dns-before.json");
        if saved.is_empty() {
            return match fs::remove_file(path) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
                _ => Ok(()),
            };
        }
        let fresh = self.folder.join("dns-before.new");
        let mut file = File::create(&fresh)?;
        file.write_all(&serde_json::to_vec(saved)?)?;
        file.sync_all()?;
        fs::rename(fresh, path)
    }

    /// Released when the returned file closes, even if the program is killed.
    fn lock(&self) -> io::Result<File> {
        let file = File::options().create(true).truncate(false).write(true).open(self.folder.join("dns.lock"))?;
        file.lock()?;
        Ok(file)
    }
}

/// Accepts `1.1.1.1`, `fe80::1%en0` and, for tests, `127.0.0.1:5300`.
fn addresses(servers: &[String]) -> Vec<SocketAddr> {
    let mut found: Vec<SocketAddr> = vec![];
    for server in servers {
        let address = server
            .parse::<SocketAddr>()
            .ok()
            .or_else(|| server.parse::<IpAddr>().ok().map(|ip| (ip, 53).into()))
            // Only addresses tied to one connection need the system's help. Never look up a name here.
            .or_else(|| server.contains('%').then(|| (server.as_str(), 53).to_socket_addrs().ok()?.next()).flatten());
        if let Some(address) = address.filter(|a| !found.contains(a)) {
            found.push(address);
        }
    }
    found
}

impl Network for Box<dyn Network> {
    fn active(&self) -> io::Result<Active> {
        (**self).active()
    }
    fn manual(&self, id: &str) -> io::Result<Option<Vec<String>>> {
        (**self).manual(id)
    }
    fn set(&self, id: &str, servers: &[String]) -> io::Result<()> {
        (**self).set(id, servers)
    }
}

/// Pretends to be the computer's settings, using a file. For tests of the real service.
pub struct FileNetwork(pub PathBuf);

#[derive(Serialize, Deserialize)]
struct Pretend {
    manual: Vec<String>,
    automatic: Vec<String>,
}

impl FileNetwork {
    fn read(&self) -> io::Result<Pretend> {
        Ok(serde_json::from_slice(&fs::read(&self.0)?)?)
    }
}

impl Network for FileNetwork {
    fn active(&self) -> io::Result<Active> {
        let Pretend { manual, automatic } = self.read()?;
        Ok(Active::Connected { id: "test".into(), manual, automatic })
    }
    fn manual(&self, _: &str) -> io::Result<Option<Vec<String>>> {
        Ok(Some(self.read()?.manual))
    }
    fn set(&self, _: &str, servers: &[String]) -> io::Result<()> {
        let now = Pretend { manual: servers.to_vec(), ..self.read()? };
        let fresh = self.0.with_extension("new");
        fs::write(&fresh, serde_json::to_vec(&now)?)?;
        fs::rename(fresh, &self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::rc::Rc;

    type Computer = (Active, BTreeMap<String, Vec<String>>);

    #[derive(Clone)]
    struct Fake(Rc<RefCell<Computer>>);

    impl Fake {
        fn new() -> Self {
            let fake = Self(Rc::new(RefCell::new((Active::Offline, BTreeMap::new()))));
            fake.join("wifi", &[]);
            fake
        }
        fn join(&self, id: &str, manual: &[&str]) {
            let mut inner = self.0.borrow_mut();
            let manual: Vec<String> = manual.iter().map(ToString::to_string).collect();
            let manual = inner.1.entry(id.into()).or_insert(manual).clone();
            inner.0 = Active::Connected { id: id.into(), manual, automatic: vec!["192.0.2.1".into()] };
        }
        fn type_in(&self, id: &str, servers: &[&str]) {
            self.set(id, &servers.iter().map(ToString::to_string).collect::<Vec<_>>()).unwrap();
        }
        fn now(&self, id: &str) -> Vec<String> {
            self.0.borrow().1[id].clone()
        }
    }
    impl Network for Fake {
        fn active(&self) -> io::Result<Active> {
            let inner = self.0.borrow();
            Ok(match &inner.0 {
                Active::Connected { id, automatic, .. } => {
                    Active::Connected { id: id.clone(), manual: inner.1[id].clone(), automatic: automatic.clone() }
                }
                other => other.clone(),
            })
        }
        fn manual(&self, id: &str) -> io::Result<Option<Vec<String>>> {
            Ok(self.0.borrow().1.get(id).cloned())
        }
        fn set(&self, id: &str, servers: &[String]) -> io::Result<()> {
            self.0.borrow_mut().1.insert(id.into(), servers.to_vec());
            Ok(())
        }
    }
    struct Setup {
        dir: tempfile::TempDir,
        network: Fake,
        takeover: Takeover<Fake>,
    }
    fn setup() -> Setup {
        let dir = tempfile::tempdir().unwrap();
        let network = Fake::new();
        Setup { takeover: Takeover::new(network.clone(), dir.path()), network, dir }
    }

    #[test]
    fn settings_come_back_exactly_even_after_a_crash() {
        for original in [&[][..], &["9.9.9.9", "2620:fe::fe"]] {
            let mut s = setup();
            s.network.type_in("wifi", original);
            assert_eq!(s.takeover.step(|_, _| true).unwrap(), State::On);
            assert_eq!(s.network.now("wifi"), [LOCAL]);
            // A fresh start after a crash must not mistake Haltward's own address for the original.
            let mut again = Takeover::new(s.network.clone(), s.dir.path());
            assert_eq!(again.step(|_, _| true).unwrap(), State::On);
            assert!(again.is_active());
            assert_eq!(again.restore().unwrap(), 0);
            assert_eq!(s.network.now("wifi"), original);
            assert!(!again.is_active());
        }
    }

    #[test]
    fn nothing_changes_unless_the_usual_servers_answer() {
        let mut s = setup();
        assert_eq!(s.takeover.step(|_, _| false).unwrap(), State::NoAnswer);
        assert!(s.network.now("wifi").is_empty());
    }

    #[test]
    fn lost_notes_lead_back_to_the_networks_own_servers() {
        let mut s = setup();
        s.takeover.step(|_, _| true).unwrap();
        std::fs::remove_dir_all(s.dir.path()).unwrap();
        s.takeover.restore_without_notes().unwrap();
        assert!(s.network.now("wifi").is_empty());

        // Started again after the notes were lost: it takes responsibility for its own address.
        let mut s = setup();
        s.network.type_in("wifi", &[LOCAL]);
        assert_eq!(s.takeover.step(|_, _| true).unwrap(), State::On);
        s.takeover.restore().unwrap();
        assert!(s.network.now("wifi").is_empty());

        s.network.type_in("wifi", &["9.9.9.9"]);
        s.takeover.restore_without_notes().unwrap();
        assert_eq!(s.network.now("wifi"), ["9.9.9.9"]);
    }

    #[test]
    fn a_new_network_or_vpn_releases_the_old_one() {
        let mut s = setup();
        s.takeover.step(|_, _| true).unwrap();
        s.network.join("cable", &["1.1.1.1"]);
        assert_eq!(s.takeover.step(|servers, _| servers == addresses(&["1.1.1.1".into()])).unwrap(), State::On);
        assert!(s.network.now("wifi").is_empty());
        assert_eq!(s.network.now("cable"), [LOCAL]);
        s.network.0.borrow_mut().0 = Active::Vpn;
        assert_eq!(s.takeover.step(|_, _| true).unwrap(), State::Vpn);
        assert_eq!(s.network.now("cable"), ["1.1.1.1"]);
    }

    #[test]
    fn a_connection_that_is_away_is_restored_later() {
        let mut s = setup();
        s.takeover.step(|_, _| true).unwrap();
        s.network.0.borrow_mut().1.remove("wifi");
        assert_eq!(s.takeover.restore().unwrap(), 1);
        s.network.type_in("wifi", &[LOCAL]);
        assert_eq!(s.takeover.restore().unwrap(), 0);
        assert!(s.network.now("wifi").is_empty());
    }

    #[test]
    fn a_change_by_someone_else_is_respected() {
        let mut s = setup();
        s.takeover.step(|_, _| true).unwrap();
        s.network.type_in("wifi", &["8.8.8.8"]);
        s.takeover.restore().unwrap();
        assert_eq!(s.network.now("wifi"), ["8.8.8.8"]);

        s.takeover.step(|_, _| true).unwrap();
        for _ in 0..2 {
            s.network.type_in("wifi", &["1.1.1.1"]);
            assert_eq!(s.takeover.step(|_, _| true).unwrap(), State::On);
        }
        s.network.type_in("wifi", &["1.1.1.1"]);
        assert_eq!(s.takeover.step(|_, _| true).unwrap(), State::Contested);
        assert_eq!(s.network.now("wifi"), ["1.1.1.1"]);
        assert!(!s.takeover.is_active());
    }

    #[test]
    fn server_addresses_are_read_without_looking_up_names() {
        let read = |s: &str| addresses(&[s.into()]).first().map(ToString::to_string);
        assert_eq!(read("1.1.1.1").as_deref(), Some("1.1.1.1:53"));
        assert_eq!(read("2620:fe::fe").as_deref(), Some("[2620:fe::fe]:53"));
        assert_eq!(read("127.0.0.1:5300").as_deref(), Some("127.0.0.1:5300"));
        assert_eq!(read("dns.example"), None);
    }
}
