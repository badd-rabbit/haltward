//! Reads and changes DNS settings on Windows with one rule in its name resolution policy.
//!
//! The rule sends every lookup to Haltward and leaves the settings of every connection as they are. It lives in a
//! part of the registry that Windows forgets when it restarts. So even if everything of Haltward fails, a restart
//! brings the usual settings back.

use haltward_dns::{Active, LOCAL, Network};
use ipconfig::{IfType, OperStatus};
use std::io::{self, ErrorKind};
use std::net::IpAddr;
use std::process::Command;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_OPTION_VOLATILE};
use winreg::{HKEY, RegKey};

const RULES: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
/// Rules an organisation sets. If there are any, Windows ignores the others.
const RULES_FROM_ABOVE: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";
const CONNECTIONS: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters";
const OURS: &str = "{7f0f2c1e-51b7-4c7e-9d1e-68616c747764}";
/// The rule names servers to ask, and nothing else.
const ASK_THESE_SERVERS: u32 = 8;
/// Lookups work the same on every connection, so there is only one setting.
const ID: &str = "windows";

pub struct SystemNetwork;

/// Where the rules are. Tests use a place that Windows does not look at.
struct Rules {
    root: HKEY,
    local: String,
    above: String,
}

impl Rules {
    fn of_windows() -> Self {
        Self { root: HKEY_LOCAL_MACHINE, local: RULES.into(), above: RULES_FROM_ABOVE.into() }
    }

    fn open(&self, path: &str) -> io::Result<Option<RegKey>> {
        match RegKey::predef(self.root).open_subkey_with_flags(path, KEY_READ) {
            Ok(key) => Ok(Some(key)),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn is_ours_set(&self) -> io::Result<bool> {
        Ok(self.open(&format!("{}\\{OURS}", self.local))?.is_some())
    }

    /// Why Haltward's rule would not work, or would take over from another one.
    fn obstacle(&self) -> io::Result<Option<&'static str>> {
        if let Some(key) = self.open(&self.above)?
            && key.enum_keys().next().is_some()
        {
            return Ok(Some("Your organisation decides how this computer looks up websites."));
        }
        let Some(key) = self.open(&self.local)? else { return Ok(None) };
        for name in key.enum_keys() {
            let name = name?;
            // Rules for some names only, such as those of a company network, still count beside Haltward's.
            let names: Vec<String> = key.open_subkey_with_flags(&name, KEY_READ)?.get_value("Name").unwrap_or_default();
            if !name.eq_ignore_ascii_case(OURS) && names.iter().any(|name| name == ".") {
                return Ok(Some("Another app on this computer already handles website lookups."));
            }
        }
        Ok(None)
    }

    fn add_ours(&self) -> io::Result<()> {
        let (rules, _) = RegKey::predef(self.root).create_subkey_with_flags(&self.local, KEY_READ | KEY_WRITE)?;
        let write = || {
            let (rule, _) = rules.create_subkey_with_options_flags(OURS, REG_OPTION_VOLATILE, KEY_WRITE)?;
            rule.set_value("Name", &vec!["."])?;
            rule.set_value("GenericDNSServers", &LOCAL)?;
            rule.set_value("ConfigOptions", &ASK_THESE_SERVERS)?;
            rule.set_value("Version", &1u32)
        };
        // Never leave half a rule behind.
        write().inspect_err(|_| drop(self.remove_ours()))
    }

    fn remove_ours(&self) -> io::Result<()> {
        let result = RegKey::predef(self.root)
            .open_subkey_with_flags(&self.local, KEY_READ | KEY_WRITE)
            .and_then(|rules| rules.delete_subkey(OURS));
        match result {
            Err(error) if error.kind() != ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        }
    }

    fn servers(&self) -> io::Result<Vec<String>> {
        Ok(if self.is_ours_set()? { vec![LOCAL.into()] } else { vec![] })
    }
}

impl Network for SystemNetwork {
    fn active(&self) -> io::Result<Active> {
        let rules = Rules::of_windows();
        if let Some(why) = rules.obstacle()? {
            return Err(unsuited(why));
        }
        let connections: Vec<Connection> =
            ipconfig::get_adapters().map_err(io::Error::other)?.iter().map(Connection::of).collect();
        let is_encrypted = |c: &Connection| c.leads_out && asks_encrypted(&rules, &c.id);
        if connections.iter().any(is_encrypted) {
            return Err(unsuited("Your lookups are encrypted (DNS over HTTPS), so Haltward leaves them alone."));
        }
        Ok(judge(connections, rules.servers()?))
    }

    fn manual(&self, id: &str) -> io::Result<Option<Vec<String>>> {
        if id == ID { Rules::of_windows().servers().map(Some) } else { Ok(None) }
    }

    fn set(&self, _: &str, servers: &[String]) -> io::Result<()> {
        let rules = Rules::of_windows();
        if servers == [LOCAL] {
            rules.add_ours()?
        } else {
            rules.remove_ours()?
        }
        // Windows notices by itself, but not at once, and it remembers earlier answers.
        run("sc.exe", &["control", "Dnscache", "paramchange"]);
        run("ipconfig.exe", &["/flushdns"]);
        Ok(())
    }
}

/// Haltward cannot help here, and nothing is broken.
fn unsuited(why: &str) -> io::Error {
    io::Error::new(ErrorKind::Unsupported, why)
}

struct Connection {
    id: String,
    leads_out: bool,
    is_tunnel: bool,
    metric: u32,
    servers: Vec<IpAddr>,
}

impl Connection {
    fn of(adapter: &ipconfig::Adapter) -> Self {
        let is_up = adapter.oper_status() == OperStatus::IfOperStatusUp;
        Self {
            id: adapter.adapter_name().into(),
            leads_out: is_up && !adapter.gateways().is_empty(),
            is_tunnel: is_up && is_tunnel(adapter.if_type(), adapter.description()),
            metric: adapter.ipv4_metric(),
            servers: adapter.dns_servers().to_vec(),
        }
    }
}

fn is_tunnel(kind: IfType, description: &str) -> bool {
    /// How VPN programs name their connections.
    const NAMES: &[&str] =
        &["vpn", "wireguard", "wintun", "tap-", "tailscale", "nordlynx", "mullvad", "proton", "anyconnect", "warp"];
    /// Parts of Windows that carry newer addresses over older networks.
    const OF_WINDOWS: &[&str] = &["teredo", "isatap", "6to4", "ip-https"];
    let description = description.to_lowercase();
    let is_named = |names: &[&str]| names.iter().any(|name| description.contains(name));
    is_named(NAMES) || kind == IfType::Ppp || (kind == IfType::Tunnel && !is_named(OF_WINDOWS))
}

fn judge(mut connections: Vec<Connection>, manual: Vec<String>) -> Active {
    if connections.iter().any(|connection| connection.is_tunnel) {
        return Active::Vpn;
    }
    connections.retain(|connection| connection.leads_out);
    if connections.is_empty() {
        return Active::Offline;
    }
    connections.sort_by_key(|connection| connection.metric);
    let mut automatic: Vec<String> = vec![];
    for server in connections.iter().flat_map(|connection| &connection.servers).filter(|server| is_real(server)) {
        let server = server.to_string();
        if !automatic.contains(&server) {
            automatic.push(server);
        }
    }
    Active::Connected { id: ID.into(), manual, automatic }
}

/// Windows lists three addresses nobody uses when a connection has no server for IPv6. Addresses that only mean
/// something together with their connection are skipped as well, because their connection is not told here.
fn is_real(server: &IpAddr) -> bool {
    match server {
        IpAddr::V4(_) => true,
        IpAddr::V6(v6) => !(v6.segments()[0] == 0xfec0 || v6.is_unicast_link_local()),
    }
}

/// True when someone told Windows to encrypt lookups on this connection.
fn asks_encrypted(rules: &Rules, connection: &str) -> bool {
    ["Doh", "Doh6"].iter().any(|kind| {
        let path = format!(r"{CONNECTIONS}\{connection}\DohInterfaceSettings\{kind}");
        let Ok(Some(servers)) = rules.open(&path) else { return false };
        servers.enum_keys().flatten().any(|server| {
            let flags = servers.open_subkey_with_flags(server, KEY_READ).and_then(|s| s.get_raw_value("DohFlags"));
            flags.is_ok_and(|flags| flags.bytes.iter().any(|byte| *byte != 0))
        })
    })
}

/// Runs a tool of Windows. Both uses only speed things up, so a failure changes nothing.
fn run(tool: &str, arguments: &[&str]) {
    use std::os::windows::process::CommandExt;
    const NO_WINDOW: u32 = 0x0800_0000;
    let _ = Command::new(crate::places::tool(tool)).args(arguments).creation_flags(NO_WINDOW).output();
}

#[cfg(test)]
mod tests {
    use super::*;
    use winreg::enums::HKEY_CURRENT_USER;

    fn connection(servers: &[&str], metric: u32) -> Connection {
        let servers = servers.iter().map(|server| server.parse().unwrap()).collect();
        Connection { id: String::new(), leads_out: true, is_tunnel: false, metric, servers }
    }

    #[test]
    fn the_preferred_connection_comes_first_and_empty_addresses_are_left_out() {
        let unused = connection(&["9.9.9.9"], 1);
        let all = vec![
            connection(&["192.168.0.1", "1.1.1.1"], 50),
            connection(&["10.0.0.1", "192.168.0.1", "fec0:0:0:ffff::1", "fe80::1"], 25),
            Connection { leads_out: false, ..unused },
        ];
        let Active::Connected { automatic, manual, .. } = judge(all, vec![]) else { panic!() };
        assert_eq!(automatic, ["10.0.0.1", "192.168.0.1", "1.1.1.1"]);
        assert!(manual.is_empty());
        assert_eq!(judge(vec![], vec![]), Active::Offline);
        let tunnel = Connection { is_tunnel: true, leads_out: false, ..connection(&[], 5) };
        assert_eq!(judge(vec![connection(&["10.0.0.1"], 1), tunnel], vec![]), Active::Vpn);
    }

    #[test]
    fn vpns_are_told_apart_from_ordinary_connections() {
        for vpn in ["WireGuard Tunnel", "TAP-Windows Adapter V9", "Tailscale Tunnel", "ExpressVPN Wintun Driver"] {
            assert!(is_tunnel(IfType::Unsupported, vpn), "{vpn}");
        }
        assert!(is_tunnel(IfType::Ppp, "Work"));
        for usual in ["Intel(R) Wi-Fi 6 AX201 160MHz", "Hyper-V Virtual Ethernet Adapter"] {
            assert!(!is_tunnel(IfType::EthernetCsmacd, usual), "{usual}");
        }
        assert!(!is_tunnel(IfType::Tunnel, "Microsoft Teredo Tunneling Adapter"));
    }

    #[test]
    fn the_rule_comes_and_goes_and_others_are_respected() {
        let base = format!(r"Software\Haltward test {}", std::process::id());
        let rules = Rules { root: HKEY_CURRENT_USER, local: format!(r"{base}\local"), above: format!(r"{base}\above") };
        let person = RegKey::predef(HKEY_CURRENT_USER);
        let test = || -> io::Result<()> {
            assert_eq!((rules.servers()?, rules.obstacle()?), (vec![], None));
            rules.remove_ours()?;
            rules.add_ours()?;
            rules.add_ours()?;
            assert_eq!((rules.servers()?, rules.obstacle()?), (vec![LOCAL.to_string()], None));

            let (other, _) = person.create_subkey(format!(r"{}\{{other}}", rules.local))?;
            other.set_value("Name", &vec![".corp.test"])?;
            assert_eq!(rules.obstacle()?, None);
            other.set_value("Name", &vec!["."])?;
            assert!(rules.obstacle()?.is_some_and(|why| why.contains("Another app")));

            rules.remove_ours()?;
            assert!(rules.servers()?.is_empty());
            assert!(
                person.open_subkey(format!(r"{}\{{other}}", rules.local)).is_ok(),
                "a rule of someone else is gone"
            );
            person.create_subkey(format!(r"{}\{{any}}", rules.above))?;
            assert!(rules.obstacle()?.is_some_and(|why| why.contains("organisation")));
            Ok(())
        };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(test));
        person.delete_subkey_all(&base).unwrap();
        result.unwrap().unwrap();
    }
}
