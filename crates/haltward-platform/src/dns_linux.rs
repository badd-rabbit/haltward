//! Reads and changes DNS settings on Linux through `systemd-resolved`.
//!
//! Its setting lives in `/run`, which is empty after every restart of the computer. So even if everything of
//! Haltward fails, a restart brings the usual settings back.

use haltward_dns::{Active, LOCAL, Network};
use std::fs::{self, Permissions};
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

const FOLDER: &str = "/run/systemd/resolved.conf.d";
/// The last name wins, so this comes after the files of other programs.
const NAME: &str = "zz-haltward.conf";
/// The first `DNS=` clears servers from other files. `~.` sends every lookup here, except names that a
/// connection claims for itself, such as those of a company network.
const SETTING: &str = "# Written by Haltward, and removed when it stops.\n[Resolve]\nDNS=\nDNS=127.0.0.1\nDomains=~.\n";
/// Lookups work the same on every connection, so there is only one setting.
const ID: &str = "systemd-resolved";

pub struct SystemNetwork;

/// One line of `resolvectl`, such as `Link 2 (enp3s0): 192.168.0.1`.
#[derive(Debug, PartialEq, Eq)]
struct Line {
    /// Number and name of the connection. None for the setting that covers all.
    link: Option<(u32, String)>,
    values: Vec<String>,
}

impl Network for SystemNetwork {
    fn active(&self) -> io::Result<Active> {
        // Without this address in place, programs ask some other server directly.
        if !fs::read_to_string("/etc/resolv.conf")?.lines().any(|line| line.trim() == "nameserver 127.0.0.53") {
            return Err(unsuited("This computer does not use systemd-resolved, which website checking needs."));
        }
        let mut routes = default_routes(&fs::read_to_string("/proc/net/route")?);
        if routes.is_empty() {
            routes = default_routes_v6(&fs::read_to_string("/proc/net/ipv6_route").unwrap_or_default());
        }
        let Some(first) = routes.first() else { return Ok(Active::Offline) };
        let tunnel = ["tun", "tap", "wg", "ppp", "ipsec", "tailscale", "proton", "nordlynx", "mullvad"];
        let takes_all = |line: &Line| line.link.is_some() && line.values.iter().any(|domain| domain == "~.");
        if tunnel.iter().any(|kind| first.starts_with(kind)) || ask("domain")?.iter().any(takes_all) {
            return Ok(Active::Vpn);
        }
        let is_used = |line: &Line| line.link.as_ref().is_none_or(|(_, name)| routes.contains(name));
        if ask("dnsovertls")?.iter().filter(|line| is_used(line)).any(|line| line.values != ["no"]) {
            return Err(unsuited("Your lookups are encrypted (DNS over TLS), so Haltward leaves them alone."));
        }
        let lines = ask("dns")?;
        Ok(Active::Connected { id: ID.into(), manual: global(&lines), automatic: offered(&lines, &routes) })
    }

    fn manual(&self, id: &str) -> io::Result<Option<Vec<String>>> {
        if id == ID { Ok(Some(global(&ask("dns")?))) } else { Ok(None) }
    }

    fn set(&self, _: &str, servers: &[String]) -> io::Result<()> {
        let file = Path::new(FOLDER).join(NAME);
        let ours = servers == [LOCAL];
        if ours {
            fs::create_dir_all(FOLDER)?;
            fs::set_permissions(FOLDER, Permissions::from_mode(0o755))?;
            fs::write(&file, SETTING)?;
            fs::set_permissions(&file, Permissions::from_mode(0o644))?;
        } else {
            // Servers that someone typed in are still in their own files, and count again without this one.
            match fs::remove_file(&file) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
                _ => {}
            }
        }
        let applied = run("systemctl", &["reload-or-restart", "systemd-resolved"]).and_then(|_| {
            // The change takes a moment to arrive. Reading the old value later would look like someone else's change.
            let started = Instant::now();
            while (global(&ask("dns").unwrap_or_default()) == [LOCAL]) != ours {
                if started.elapsed() > Duration::from_secs(5) {
                    return Err(io::Error::other("systemd-resolved did not accept the DNS setting."));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Ok(())
        });
        if applied.is_err() && ours {
            // Never leave a setting behind that may start to count later.
            let _ = fs::remove_file(&file);
            let _ = run("systemctl", &["reload-or-restart", "systemd-resolved"]);
        }
        applied?;
        let _ = run("resolvectl", &["flush-caches"]);
        Ok(())
    }
}

/// Haltward cannot help here, and nothing is broken.
fn unsuited(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, why)
}

fn global(lines: &[Line]) -> Vec<String> {
    lines.iter().find(|line| line.link.is_none()).map(|line| line.values.clone()).unwrap_or_default()
}

/// The servers of every connection that leads to the internet, the preferred connection first.
fn offered(lines: &[Line], routes: &[String]) -> Vec<String> {
    let mut found = vec![];
    for route in routes {
        for line in lines {
            let Some((number, _)) = line.link.as_ref().filter(|(_, name)| name == route) else { continue };
            for server in &line.values {
                // These addresses mean nothing without their connection.
                let local = server.starts_with("fe80:") && !server.contains('%');
                found.push(if local { format!("{server}%{number}") } else { server.clone() });
            }
        }
    }
    found
}

/// Connections that lead to the internet, the preferred one first.
fn default_routes(table: &str) -> Vec<String> {
    let mut routes: Vec<(u32, String)> = table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let is_default = fields.get(1) == Some(&"00000000") && fields.get(7) == Some(&"00000000");
            is_default.then(|| Some((fields.get(6)?.parse().ok()?, fields[0].to_string())))?
        })
        .collect();
    in_order(&mut routes)
}

fn default_routes_v6(table: &str) -> Vec<String> {
    let mut routes: Vec<(u32, String)> = table
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let is_default = fields.get(1) == Some(&"00") && fields.get(9).is_some_and(|name| *name != "lo");
            is_default.then(|| Some((u32::from_str_radix(fields.get(5)?, 16).ok()?, fields[9].to_string())))?
        })
        .collect();
    in_order(&mut routes)
}

fn in_order(routes: &mut Vec<(u32, String)>) -> Vec<String> {
    routes.sort();
    let mut names: Vec<String> = vec![];
    for (_, name) in routes.drain(..) {
        if !names.contains(&name) {
            names.push(name);
        }
    }
    names
}

fn ask(what: &str) -> io::Result<Vec<Line>> {
    Ok(parse(&run("resolvectl", &[what])?))
}

fn parse(text: &str) -> Vec<Line> {
    let line = |line: &str| {
        let (name, values) = line.split_once(": ").or_else(|| Some((line.strip_suffix(':')?, "")))?;
        let link = match name.trim() {
            "Global" => None,
            name => {
                let (number, name) = name.strip_prefix("Link ")?.split_once(" (")?;
                Some((number.parse().ok()?, name.strip_suffix(')')?.to_string()))
            }
        };
        Some(Line { link, values: values.split_whitespace().map(String::from).collect() })
    };
    text.lines().filter_map(line).collect()
}

fn run(program: &str, arguments: &[&str]) -> io::Result<String> {
    // Fixed folders, so nobody can put another program in the way.
    let output = Command::new(program).args(arguments).env("PATH", "/usr/bin:/bin").env("LC_ALL", "C").output()?;
    if !output.status.success() {
        let said = String::from_utf8_lossy(&output.stderr);
        return Err(io::Error::other(format!("{program} did not work. {}", said.trim())));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_preferred_connection_comes_first() {
        let table = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
            wlp5s0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
            enp3s0\t00000000\t0100A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
            docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n";
        let routes = default_routes(table);
        assert_eq!(routes, ["enp3s0", "wlp5s0"]);
        let lines = parse(
            "Global:\nLink 2 (enp3s0): 192.168.0.1\nLink 3 (wlp5s0): fe80::1 192.168.1.1\nLink 7 (docker0): 9.9.9.9\n",
        );
        assert_eq!(offered(&lines, &routes), ["192.168.0.1", "fe80::1%3", "192.168.1.1"]);
        assert!(global(&lines).is_empty());
        assert_eq!(global(&parse("Global: 127.0.0.1 ::1\n")), ["127.0.0.1", "::1"]);
        assert!(default_routes("Iface\n").is_empty());
    }

    #[test]
    fn this_computer_can_be_read() {
        // Reads only. The answer depends on where the test runs.
        if let Ok(Active::Connected { id, manual, .. }) = SystemNetwork.active() {
            assert_eq!(SystemNetwork.manual(&id).unwrap(), Some(manual));
        }
    }
}
