//! Started by the system. The options exist for tests and development.

#[cfg(windows)]
mod bin_windows;

#[cfg(any(target_os = "macos", target_os = "linux", windows))]
fn main() -> std::process::ExitCode {
    match start() {
        Ok(()) => 0.into(),
        Err(error) => {
            eprintln!("{error}");
            1.into()
        }
    }
}

/// `haltwardd [watchdog | restore-dns] [test options]`
#[cfg(any(target_os = "macos", target_os = "linux", windows))]
fn start() -> Result<(), String> {
    use haltwardd::{Config, Links, Source, run};
    use std::path::PathBuf;

    const USAGE: &str = "Usage: haltwardd [watchdog|restore-dns] --data FOLDER --only-under PID [--watch FOLDER]... [--pretend-network FILE --listen ADDRESS] [--pack FILE --pack-key KEY]";
    let mut args = std::env::args().skip(1).peekable();
    let role = args.next_if(|a| !a.starts_with("--")).unwrap_or_default();
    let mut config = Config::installed();
    if args.peek().is_none() {
        #[cfg(windows)]
        match role.as_str() {
            "" => return bin_windows::start("guard"),
            "watchdog" => return bin_windows::start("watchdog"),
            _ => {}
        }
        #[cfg(unix)]
        if haltwardd::me() != 0 {
            return Err("The Haltward service is started by the system. Use `haltward --install`.".into());
        }
    } else {
        // A test copy starts with nothing, so it can never act on the real computer.
        config = Config {
            data: PathBuf::new(),
            socket: PathBuf::new(),
            folders: vec![],
            expects_helper: false,
            links: None,
            threats: Source { key: [0; 32], link: None, bundled: PathBuf::new() },
            updates: None,
            only_under: None,
            stop: None,
        };
        let (mut pretend, mut listen) = (None, None);
        while let Some(flag) = args.next() {
            let value = args.next().ok_or(USAGE)?;
            match flag.as_str() {
                "--data" => {
                    config.data = value.clone().into();
                    config.socket = haltward_ipc::socket_for(&config.data);
                }
                "--watch" => config.folders.push(value.into()),
                "--only-under" => config.only_under = Some(value.parse().map_err(|_| USAGE)?),
                "--expect-helper" => config.expects_helper = value == "yes",
                "--pretend-network" => pretend = Some(PathBuf::from(value)),
                "--listen" => listen = Some(value.parse().map_err(|_| USAGE)?),
                "--pack" => config.threats.bundled = value.into(),
                "--pack-key" => config.threats.key = haltward_pack::parse_key(&value).ok_or(USAGE)?,
                _ => return Err(USAGE.into()),
            }
        }
        if config.data.as_os_str().is_empty() || config.only_under.is_none() || pretend.is_some() != listen.is_some() {
            return Err(USAGE.into());
        }
        config.links = listen.map(|listen| Links { listen, pretend });
    }
    match (role.as_str(), &config.links) {
        ("", _) => run(config),
        ("watchdog", Some(links)) => links.watch_over(&config.data),
        ("restore-dns", Some(links)) => match links.restore(&config.data).map_err(|e| e.to_string())? {
            0 => Ok(()),
            _ => Err("A connection that is not available right now still uses Haltward for DNS. Remove 127.0.0.1 from its DNS servers in the network settings.".into()),
        },
        _ => Err(USAGE.into()),
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
fn main() {
    eprintln!("The Haltward service is not available on this system yet.");
}
