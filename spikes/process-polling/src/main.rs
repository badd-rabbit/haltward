// Launch short processes, count how many a poller sees with their command line.
use std::{collections::HashSet, process::Command, thread, time::{Duration, Instant}};
use std::sync::{Arc, Mutex, atomic::{AtomicBool, Ordering}};
use libproc::processes::{pids_by_type, ProcFilter};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

fn cpu_seconds() -> f64 {
    let out = Command::new("ps").args(["-o", "time=", "-p", &std::process::id().to_string()]).output().unwrap();
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    s.split(':').fold(0.0, |a, p| a * 60.0 + p.parse::<f64>().unwrap_or(0.0))
}
fn main() {
    let n = 40;
    for poll_ms in [5u64, 10, 25] {
        let stop = Arc::new(AtomicBool::new(false));
        let seen = Arc::new(Mutex::new(HashSet::<u32>::new()));
        let (s2, seen2) = (stop.clone(), seen.clone());
        let t = thread::spawn(move || {
            // Cheap pass: list process IDs only. Look up details only for new ones.
            let mut sys = System::new().unwrap();
            let kind = ProcessRefreshKind::nothing().without_tasks().with_cmd(UpdateKind::Always);
            let mut known = HashSet::<u32>::new();
            let (mut polls, mut busy) = (0u32, Duration::ZERO);
            while !s2.load(Ordering::Relaxed) {
                let a = Instant::now();
                let now: HashSet<u32> = pids_by_type(ProcFilter::All).unwrap().into_iter().collect();
                let fresh: Vec<Pid> = now.difference(&known).map(|p| Pid::from_u32(*p)).collect();
                if !fresh.is_empty() {
                    sys.refresh_processes_specifics(ProcessesToUpdate::Some(&fresh), true, kind);
                    let mut set = seen2.lock().unwrap();
                    for p in &fresh { if sys.process(*p).is_some_and(|x| !x.cmd().is_empty()) { set.insert(p.as_u32()); } }
                }
                known = now;
                busy += a.elapsed(); polls += 1;
                thread::sleep(Duration::from_millis(poll_ms));
            }
            busy / polls
        });
        thread::sleep(Duration::from_millis(200));
        let (c0, w0) = (cpu_seconds(), Instant::now());
        for life in [5u64, 20, 50] {
            let mut pids = vec![];
            for _ in 0..n {
                let mut c = Command::new("/bin/sleep").arg(format!("{}", life as f64 / 1000.0)).spawn().unwrap();
                pids.push(c.id()); c.wait().unwrap();
            }
            let set = seen.lock().unwrap();
            let hit = pids.iter().filter(|p| set.contains(p)).count();
            println!("poll {poll_ms:>3} ms  life {life:>3} ms  seen {:>3}%", hit * 100 / n);
        }
        let (c1, w1) = (cpu_seconds(), Instant::now());
        thread::sleep(Duration::from_secs(6));
        println!("poll {poll_ms:>3} ms  idle cpu {:.1}%", 100.0 * (cpu_seconds() - c1) / w1.elapsed().as_secs_f64());
        let cpu = 100.0 * (cpu_seconds() - c0) / w0.elapsed().as_secs_f64();
        stop.store(true, Ordering::Relaxed);
        println!("poll {poll_ms:>3} ms  avg refresh {:?}  cpu {cpu:.1}% of one core", t.join().unwrap());
    }
}
