use crate::message::{self, DOES_NOT_EXIST, HEALTH, NOT_UNDERSTOOD, REFUSED, SERVER_FAILED};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

/// Each worker handles one lookup at a time, so slow lookups do not hold up the rest.
const WORKERS: usize = 48;
const MOST_CONNECTIONS: usize = 32;
const PER_SERVER: Duration = Duration::from_millis(1500);
const IN_TOTAL: Duration = Duration::from_secs(4);
const CONNECTION_PATIENCE: Duration = Duration::from_secs(10);
/// macOS asks for this itself to test a connection. Some home routers ignore more technical questions.
const NEUTRAL: &str = "captive.apple.com";
/// Firefox looks this up and, if it does not exist, leaves DNS to the system unless its owner chose otherwise.
const FIREFOX_SIGNAL: &str = "use-application-dns.net";

type Judge = dyn Fn(&str) -> bool + Send + Sync;

/// Whether lookups are getting through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Health {
    Good,
    /// Nothing has been answered for a while, though people are asking.
    Failing,
}

struct Shared {
    upstreams: RwLock<Vec<SocketAddr>>,
    blocks: Box<Judge>,
    /// Failures in a row, and when they began.
    failures: Mutex<Option<(usize, Instant)>>,
    connections: AtomicUsize,
}

pub struct Resolver {
    shared: Arc<Shared>,
    address: SocketAddr,
}

impl Resolver {
    /// `blocks` decides about each name. It is called for every lookup, so it must be quick.
    pub fn start(listen: SocketAddr, blocks: Box<Judge>) -> io::Result<Self> {
        let udp = UdpSocket::bind(listen)?;
        let address = udp.local_addr()?;
        let tcp = TcpListener::bind(address)?;
        let shared = Arc::new(Shared {
            upstreams: RwLock::default(),
            blocks,
            failures: Mutex::default(),
            connections: AtomicUsize::new(0),
        });
        for _ in 0..WORKERS {
            let (udp, shared) = (udp.try_clone()?, Arc::clone(&shared));
            spawn(move || serve_udp(&udp, &shared))?;
        }
        let shared_tcp = Arc::clone(&shared);
        spawn(move || serve_tcp(&tcp, &shared_tcp))?;
        Ok(Self { shared, address })
    }

    pub fn address(&self) -> SocketAddr {
        self.address
    }

    pub fn use_upstreams(&self, upstreams: &[SocketAddr]) {
        let changed = *read(&self.shared.upstreams) != upstreams;
        if changed {
            *self.shared.upstreams.write().unwrap_or_else(PoisonError::into_inner) = upstreams.to_vec();
            self.shared.note(true);
        }
    }

    /// Asks the current upstreams a neutral question. True if any of them answers.
    pub fn can_reach_upstream(&self) -> bool {
        let query = message::query(random_id(), NEUTRAL, 1);
        self.shared.forward(&query, query.len(), ask_udp).is_some()
    }

    pub fn forget_failures(&self) {
        self.shared.note(true);
    }

    pub fn health(&self) -> Health {
        let failures = self.shared.failures.lock().unwrap_or_else(PoisonError::into_inner);
        match *failures {
            Some((count, since)) if count >= 5 && since.elapsed() > Duration::from_secs(8) => Health::Failing,
            _ => Health::Good,
        }
    }
}

/// True if a Haltward resolver answers at this address.
pub fn is_alive(address: SocketAddr) -> bool {
    let query = message::query(random_id(), HEALTH, 1);
    ask_udp(address, &query, query.len(), Instant::now() + Duration::from_millis(700))
        .is_ok_and(|answer| message::is_health_reply(&answer))
}

impl Shared {
    fn answer(&self, query: &[u8], ask: Ask) -> Option<Vec<u8>> {
        if query.len() < message::HEADER || query[2] & 0x80 != 0 {
            return None;
        }
        let Some(question) = message::question(query) else {
            return Some(message::reply(query, message::HEADER, NOT_UNDERSTOOD));
        };
        if question.name == HEALTH {
            return Some(message::health_reply(query, question.end));
        }
        if question.name == FIREFOX_SIGNAL || (self.blocks)(&question.name) {
            return Some(message::reply(query, question.end, DOES_NOT_EXIST));
        }
        let answer = self.forward(query, question.end, ask);
        self.note(answer.is_some());
        Some(answer.unwrap_or_else(|| message::reply(query, question.end, SERVER_FAILED)))
    }

    /// Tries each upstream, twice if time allows. Prefers a real answer over an error.
    fn forward(&self, query: &[u8], end: usize, ask: Ask) -> Option<Vec<u8>> {
        let upstreams = read(&self.upstreams).clone();
        let deadline = Instant::now() + IN_TOTAL;
        let mut error = None;
        for upstream in upstreams.iter().chain(&upstreams) {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            match ask(*upstream, query, end, deadline.min(now + PER_SERVER)) {
                Ok(answer) if matches!(message::code(&answer), SERVER_FAILED | REFUSED) => {
                    if error.is_some() {
                        break;
                    }
                    error = Some(answer);
                }
                Ok(answer) => return Some(answer),
                Err(_) => {}
            }
        }
        error
    }

    fn note(&self, worked: bool) {
        let mut failures = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
        *failures = match *failures {
            _ if worked => None,
            None => Some((1, Instant::now())),
            Some((count, since)) => Some((count + 1, since)),
        };
    }
}

type Ask = fn(SocketAddr, &[u8], usize, Instant) -> io::Result<Vec<u8>>;

fn serve_udp(socket: &UdpSocket, shared: &Shared) {
    let mut buffer = vec![0; 4096];
    loop {
        match socket.recv_from(&mut buffer) {
            Ok((size, client)) => {
                if let Some(answer) = shared.answer(&buffer[..size], ask_udp) {
                    let _ = socket.send_to(&answer, client);
                }
            }
            // Windows reports here that an earlier asker has gone. That says nothing about the next one.
            Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
}

fn serve_tcp(listener: &TcpListener, shared: &Arc<Shared>) {
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else {
            std::thread::sleep(Duration::from_millis(50));
            continue;
        };
        if shared.connections.fetch_add(1, Ordering::Relaxed) >= MOST_CONNECTIONS {
            shared.connections.fetch_sub(1, Ordering::Relaxed);
            continue;
        }
        let worker = Arc::clone(shared);
        let started = spawn(move || {
            let _ = stream.set_read_timeout(Some(CONNECTION_PATIENCE));
            let _ = stream.set_write_timeout(Some(CONNECTION_PATIENCE));
            while let Ok(query) = read_message(&mut stream) {
                let Some(answer) = worker.answer(&query, ask_tcp) else { break };
                if write_message(&mut stream, &answer).is_err() {
                    break;
                }
            }
            worker.connections.fetch_sub(1, Ordering::Relaxed);
        });
        if started.is_err() {
            shared.connections.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

/// Uses a new port for every question, which makes answers hard to forge.
fn ask_udp(server: SocketAddr, query: &[u8], end: usize, deadline: Instant) -> io::Result<Vec<u8>> {
    let any: SocketAddr =
        if server.is_ipv4() { (Ipv4Addr::UNSPECIFIED, 0).into() } else { (Ipv6Addr::UNSPECIFIED, 0).into() };
    let socket = UdpSocket::bind(any)?;
    socket.connect(server)?;
    socket.send(query)?;
    let mut buffer = vec![0; 65535];
    loop {
        socket.set_read_timeout(Some(left(deadline)?))?;
        let size = socket.recv(&mut buffer)?;
        if message::answers(query, end, &buffer[..size]) {
            buffer.truncate(size);
            return Ok(buffer);
        }
    }
}

fn ask_tcp(server: SocketAddr, query: &[u8], end: usize, deadline: Instant) -> io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect_timeout(&server, left(deadline)?)?;
    stream.set_read_timeout(Some(left(deadline)?))?;
    stream.set_write_timeout(Some(left(deadline)?))?;
    write_message(&mut stream, query)?;
    let answer = read_message(&mut stream)?;
    if message::answers(query, end, &answer) { Ok(answer) } else { Err(io::ErrorKind::InvalidData.into()) }
}

fn read_message(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut size = [0; 2];
    stream.read_exact(&mut size)?;
    let mut message = vec![0; usize::from(u16::from_be_bytes(size))];
    stream.read_exact(&mut message)?;
    Ok(message)
}

fn write_message(stream: &mut TcpStream, message: &[u8]) -> io::Result<()> {
    let size = u16::try_from(message.len()).map_err(|_| io::ErrorKind::InvalidData)?;
    // One write, so the size and the message travel together.
    stream.write_all(&[&size.to_be_bytes(), message].concat())
}

fn left(deadline: Instant) -> io::Result<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() { Err(io::ErrorKind::TimedOut.into()) } else { Ok(left) }
}

fn spawn(work: impl FnOnce() + Send + 'static) -> io::Result<()> {
    std::thread::Builder::new().name("dns".into()).stack_size(256 * 1024).spawn(work).map(drop)
}

fn read<T>(lock: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(PoisonError::into_inner)
}

fn random_id() -> [u8; 2] {
    use std::hash::{BuildHasher, Hasher, RandomState};
    let bytes = RandomState::new().build_hasher().finish().to_ne_bytes();
    [bytes[0], bytes[1]]
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCAL: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    /// Answers every question with `code`, over UDP and TCP.
    fn upstream(code: u8) -> SocketAddr {
        let udp = UdpSocket::bind(LOCAL).unwrap();
        let address = udp.local_addr().unwrap();
        let tcp = TcpListener::bind(address).unwrap();
        std::thread::spawn(move || {
            let mut buffer = [0; 4096];
            while let Ok((size, client)) = udp.recv_from(&mut buffer) {
                // Like many home routers, stay silent about anything but ordinary names.
                if buffer[message::HEADER] == 0 {
                    continue;
                }
                // A forged answer to another question arrives first.
                let forged = message::query([buffer[0], buffer[1]], "forged.test", 1);
                udp.send_to(&message::reply(&forged, forged.len(), 0), client).unwrap();
                udp.send_to(&message::reply(&buffer[..size], size, code), client).unwrap();
            }
        });
        std::thread::spawn(move || {
            for mut stream in tcp.incoming().flatten() {
                let query = read_message(&mut stream).unwrap();
                write_message(&mut stream, &message::reply(&query, query.len(), code)).unwrap();
            }
        });
        address
    }
    fn silent() -> SocketAddr {
        let socket = UdpSocket::bind(LOCAL).unwrap();
        let address = socket.local_addr().unwrap();
        std::mem::forget(socket);
        address
    }
    fn resolver(upstreams: &[SocketAddr]) -> Resolver {
        let resolver = Resolver::start(LOCAL, Box::new(|name| name.ends_with("evil.test"))).unwrap();
        resolver.use_upstreams(upstreams);
        resolver
    }
    fn ask(resolver: &Resolver, ask: Ask, name: &str) -> u8 {
        let query = message::query([7, 7], name, 1);
        let answer = ask(resolver.address(), &query, query.len(), Instant::now() + Duration::from_secs(6)).unwrap();
        message::code(&answer)
    }

    #[test]
    fn bad_names_are_refused_and_others_pass_through() {
        let resolver = resolver(&[upstream(0)]);
        for how in [ask_udp as Ask, ask_tcp] {
            assert_eq!(ask(&resolver, how, "good.test"), 0);
            assert_eq!(ask(&resolver, how, "a.EVIL.test"), DOES_NOT_EXIST);
        }
        assert!(is_alive(resolver.address()));
        assert!(!is_alive(upstream(0)), "another resolver must not be mistaken for Haltward");
        assert!(resolver.can_reach_upstream());
    }

    #[test]
    fn a_silent_or_broken_server_is_skipped() {
        let resolver = resolver(&[silent(), upstream(SERVER_FAILED), upstream(0)]);
        assert_eq!(ask(&resolver, ask_udp, "good.test"), 0);
        resolver.use_upstreams(&[silent()]);
        assert_eq!(ask(&resolver, ask_udp, "good.test"), SERVER_FAILED);
        assert!(!resolver.can_reach_upstream());
        assert_eq!(resolver.health(), Health::Good, "one failure is not an outage");
    }

    #[test]
    fn nonsense_does_not_stop_it() {
        let resolver = resolver(&[upstream(0)]);
        let socket = UdpSocket::bind(LOCAL).unwrap();
        for size in 0..200u8 {
            socket.send_to(&vec![size.wrapping_mul(31); usize::from(size)], resolver.address()).unwrap();
        }
        assert_eq!(ask(&resolver, ask_udp, "good.test"), 0);
    }

    #[test]
    fn slow_lookups_do_not_hold_up_blocked_ones() {
        let resolver = resolver(&[silent()]);
        let socket = UdpSocket::bind(LOCAL).unwrap();
        for id in 0..30 {
            socket.send_to(&message::query([1, id], "slow.test", 1), resolver.address()).unwrap();
        }
        let started = Instant::now();
        assert_eq!(ask(&resolver, ask_udp, "evil.test"), DOES_NOT_EXIST);
        assert!(started.elapsed() < Duration::from_millis(500));
    }
}
