//! Reads and changes DNS settings on macOS with the system's own tools.

use haltward_dns::{Active, Network};
use std::io::{self, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub struct SystemNetwork;

/// Keys and values of one `scutil` answer. Every item of a list carries the list's name.
type Values = Vec<(String, String)>;

impl Network for SystemNetwork {
    fn active(&self) -> io::Result<Active> {
        let global = show(&["State:/Network/Global/IPv4".into(), "State:/Network/Global/IPv6".into()])?;
        let Some((id, interface)) =
            global.iter().find_map(|v| Some((first(v, "PrimaryService")?, first(v, "PrimaryInterface")?)))
        else {
            return Ok(Active::Offline);
        };
        let [service, manual, automatic] = <[Values; 3]>::try_from(show(&[
            format!("Setup:/Network/Service/{id}"),
            format!("Setup:/Network/Service/{id}/DNS"),
            format!("State:/Network/Service/{id}/DNS"),
        ])?)
        .map_err(|_| unexpected())?;
        // VPN apps often bring a connection that is not listed in the system's settings.
        let tunnel = ["utun", "ipsec", "ppp", "tun", "tap"].iter().any(|kind| interface.starts_with(kind));
        if tunnel || first(&service, "UserDefinedName").is_none() {
            return Ok(Active::Vpn);
        }
        Ok(Active::Connected { id: id.into(), manual: servers(&manual), automatic: servers(&automatic) })
    }

    fn manual(&self, id: &str) -> io::Result<Option<Vec<String>>> {
        let answers = show(&[format!("Setup:/Network/Service/{id}"), format!("Setup:/Network/Service/{id}/DNS")])?;
        let [service, manual] = <[Values; 2]>::try_from(answers).map_err(|_| unexpected())?;
        Ok(first(&service, "UserDefinedName").map(|_| servers(&manual)))
    }

    fn set(&self, id: &str, servers: &[String]) -> io::Result<()> {
        let service = show(&[format!("Setup:/Network/Service/{id}")])?;
        let name = service.first().and_then(|v| first(v, "UserDefinedName")).ok_or(io::ErrorKind::NotFound)?;
        let mut command = Command::new("/usr/sbin/networksetup");
        command.args(["-setdnsservers", name]);
        if servers.is_empty() {
            command.arg("empty")
        } else {
            command.args(servers)
        };
        let output = command.output()?;
        // The change takes a moment to arrive. Reading the old value later would look like someone else's change.
        let started = Instant::now();
        while self.manual(id)?.as_deref() != Some(servers) {
            if started.elapsed() > Duration::from_secs(5) {
                let said = [output.stdout, output.stderr].concat();
                return Err(io::Error::other(format!(
                    "macOS did not accept the DNS setting. {}",
                    String::from_utf8_lossy(&said).trim()
                )));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = Command::new("/usr/bin/dscacheutil").arg("-flushcache").status();
        Ok(())
    }
}

fn first<'a>(values: &'a Values, key: &str) -> Option<&'a str> {
    values.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

fn servers(values: &Values) -> Vec<String> {
    values.iter().filter(|(k, _)| k == "ServerAddresses").map(|(_, v)| v.clone()).collect()
}

fn unexpected() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "macOS described the network in an unexpected way")
}

fn show(keys: &[String]) -> io::Result<Vec<Values>> {
    let mut child =
        Command::new("/usr/sbin/scutil").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn()?;
    let script: String = keys.iter().map(|key| format!("show {key}\n")).collect();
    // Dropping the input afterwards ends the tool.
    let written = child.stdin.take().map_or(Ok(()), |mut input| input.write_all(script.as_bytes()));
    let output = child.wait_with_output()?;
    written?;
    let answers = parse(&String::from_utf8_lossy(&output.stdout));
    if answers.len() == keys.len() { Ok(answers) } else { Err(unexpected()) }
}

fn parse(text: &str) -> Vec<Values> {
    let mut answers: Vec<Values> = vec![];
    // Names of the lists and groups we are inside of. The outermost has none.
    let mut inside: Vec<String> = vec![];
    for line in text.lines().map(str::trim) {
        if inside.is_empty() {
            if line == "No such key" {
                answers.push(vec![]);
            } else if line.ends_with('{') {
                answers.push(vec![]);
                inside.push(String::new());
            }
        } else if line == "}" {
            inside.pop();
        } else if let Some((key, value)) = line.split_once(" : ") {
            let in_list = inside.len() > 1 && key.bytes().all(|b| b.is_ascii_digit());
            let key = if in_list { inside[inside.len() - 1].clone() } else { key.to_string() };
            if value.ends_with('{') {
                inside.push(key);
            } else if let Some(answer) = answers.last_mut() {
                answer.push((key, value.to_string()));
            }
        }
    }
    answers
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scutil_answers_are_understood() {
        let text = "<dictionary> {\n  DomainName : lan\n  ServerAddresses : <array> {\n    0 : 192.168.0.1\n    1 : fe80::1%en0\n  }\n}\n  No such key\n<dictionary> {\n  UserDefinedName : Ann's : Wi-Fi\n}\n";
        let answers = parse(text);
        assert_eq!(answers.len(), 3);
        assert_eq!(servers(&answers[0]), ["192.168.0.1", "fe80::1%en0"]);
        assert!(answers[1].is_empty());
        assert_eq!(first(&answers[2], "UserDefinedName"), Some("Ann's : Wi-Fi"));
    }

    #[test]
    fn this_computer_can_be_read() {
        // Reads only. The answer depends on where the test runs.
        if let Active::Connected { id, manual, .. } = SystemNetwork.active().unwrap() {
            assert_eq!(SystemNetwork.manual(&id).unwrap(), Some(manual));
        }
        assert_eq!(SystemNetwork.manual("no-such-service").unwrap(), None);
    }
}
