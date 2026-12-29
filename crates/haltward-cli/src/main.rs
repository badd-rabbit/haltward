mod install;
mod messages;
mod preview;
mod safe;
mod service;
mod shell;
#[cfg(windows)]
mod toast;

use clap::{Parser, Subcommand};
use haltward_engine::{Engine, ScanError, Verdict, analyze_command};
use serde_json::json;
use std::io::Read;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

/// Guards this computer against malicious files, links and terminal commands.
#[derive(Parser)]
#[command(
    name = "haltward",
    version,
    args_conflicts_with_subcommands = true,
    arg_required_else_help = true,
    after_help = "Exit codes: 0 clear, 1 dangerous, 2 could not finish, 3 unsure."
)]
struct Cli {
    /// Preview Haltward without installing it. It only reports, and changes nothing.
    #[arg(long, group = "mode")]
    r#try: bool,
    /// Install Haltward on this computer.
    #[arg(long, group = "mode")]
    install: bool,
    /// Remove Haltward and restore your settings.
    #[arg(long, group = "mode")]
    uninstall: bool,
    /// For the guard: put this version in place of the installed one.
    #[arg(long, hide = true, requires = "install", value_name = "STEP")]
    update: Option<install::Step>,
    /// What to do with quarantined files when uninstalling. Asks if not given.
    #[arg(long, requires = "uninstall", value_name = "CHOICE")]
    quarantine: Option<install::Keep>,
    /// For tests: write or remove files under this folder, and start nothing.
    #[arg(long, hide = true, value_name = "FOLDER")]
    stage: Option<PathBuf>,
    /// Keep the window open at the end. For the entry in the list of installed apps.
    #[cfg(windows)]
    #[arg(long, hide = true, requires = "uninstall")]
    wait: bool,
    /// Write the installer package to this file instead of installing it.
    #[cfg(target_os = "linux")]
    #[arg(long, group = "mode", value_name = "FILE")]
    package: Option<PathBuf>,
    /// Stop the preview after this many seconds.
    #[arg(long, requires = "try", value_name = "SECONDS")]
    seconds: Option<u64>,
    /// Files or folders to check during the preview.
    #[arg(requires = "try", value_name = "PATH")]
    paths: Vec<PathBuf>,
    #[command(subcommand)]
    action: Option<Action>,
}

#[derive(Subcommand)]
enum Action {
    /// Check files and folders.
    Scan {
        #[arg(required = true, value_name = "PATH")]
        paths: Vec<PathBuf>,
        /// Print one JSON object per result, for use by other programs.
        #[arg(long)]
        json: bool,
        /// For the window: first print how many files there are.
        #[arg(long, hide = true, requires = "json")]
        count: bool,
    },
    /// Judge a command without running it. Reads it from standard input if not given.
    CheckCommand {
        command: Option<String>,
        /// For the shell add-on: quick, silent when clear, and exit code 1 only for dangerous commands.
        #[arg(long, hide = true, conflicts_with = "command")]
        hook: bool,
    },
    /// Look for a newer version of Haltward and install it. This also happens by itself every day.
    Update,
    /// Show what is protecting this computer, and what was found on it.
    Status,
    /// Show what Haltward found and did.
    History,
    /// List, restore or delete quarantined files.
    Quarantine {
        #[command(subcommand)]
        action: Option<QuarantineAction>,
    },
    /// Turn a guard on or off.
    Guard { name: GuardName, state: OnOff },
    /// Turn website checking on or off, or allow one website.
    Links {
        #[command(subcommand)]
        action: LinksAction,
    },
    /// Check commands before they run, in your own terminal.
    Shell { state: Option<OnOff> },
    /// Shows notifications. Started by the system.
    #[command(hide = true)]
    Notifier {
        #[arg(long)]
        print: bool,
    },
}

#[derive(Subcommand)]
enum QuarantineAction {
    /// Put a file back where it was. It will not be quarantined again.
    Restore { number: String },
    /// Delete a file for good.
    Delete { number: String },
}

#[derive(Subcommand)]
enum LinksAction {
    On,
    Off,
    /// Never block this website, for example example.com.
    Allow {
        site: String,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum GuardName {
    Commands,
    Files,
    Links,
    /// Installing new versions of Haltward by itself.
    Updates,
}

#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum OnOff {
    On,
    Off,
}

/// What the system asks for.
const PERMISSION: &str = if cfg!(windows) { "permission" } else { "password" };

fn guard(name: GuardName, state: OnOff) -> Result<u8, String> {
    use haltward_ipc::{Request, Switch};
    let (guard, word) = match name {
        GuardName::Commands => (Switch::Commands, "commands"),
        GuardName::Files => (Switch::Files, "files"),
        GuardName::Links => (Switch::Links, "links"),
        GuardName::Updates => (Switch::Updates, "updates"),
    };
    let on = state == OnOff::On;
    if !install::is_root() && std::env::var_os("HALTWARD_SOCKET").is_none() {
        println!("Changing protection needs your {PERMISSION}.");
        return install::with_password(&["guard", word, if on { "on" } else { "off" }]);
    }
    service::act(&Request::Switch { guard, on })
}

fn links(action: LinksAction) -> Result<u8, String> {
    use haltward_ipc::Request;
    let site = match action {
        LinksAction::On => return guard(GuardName::Links, OnOff::On),
        LinksAction::Off => return guard(GuardName::Links, OnOff::Off),
        LinksAction::Allow { site } => site,
    };
    if !install::is_root() && std::env::var_os("HALTWARD_SOCKET").is_none() {
        println!("Changing protection needs your {PERMISSION}.");
        return install::with_password(&["links", "allow", "--", &site]);
    }
    service::act(&Request::AllowSite { site })
}

fn other(cli: Cli) -> Result<u8, String> {
    use haltward_ipc::Request;
    #[cfg(target_os = "linux")]
    if let Some(file) = cli.package {
        return install::package(&file);
    }
    if let Some(step) = cli.update {
        return install::update(step);
    }
    match cli.action {
        Some(Action::Status) => service::status(),
        Some(Action::Update) => service::act(&Request::Update),
        Some(Action::History) => service::history(),
        Some(Action::Quarantine { action: None }) => service::quarantine(),
        Some(Action::Quarantine { action: Some(QuarantineAction::Restore { number }) })
            if !install::is_root() && std::env::var_os("HALTWARD_SOCKET").is_none() =>
        {
            println!("Restoring a dangerous file needs your {PERMISSION}.");
            install::with_password(&["quarantine", "restore", &number])
        }
        Some(Action::Quarantine { action: Some(QuarantineAction::Restore { number }) }) => {
            service::act(&Request::Restore { id: number })
        }
        Some(Action::Quarantine { action: Some(QuarantineAction::Delete { number }) }) => {
            service::act(&Request::Delete { id: number })
        }
        Some(Action::Guard { name, state }) => guard(name, state),
        Some(Action::Links { action }) => links(action),
        Some(Action::Shell { state: Some(OnOff::On) }) => shell::on(),
        Some(Action::Shell { state: Some(OnOff::Off) }) => shell::off(),
        Some(Action::Shell { state: None }) => shell::status(),
        Some(Action::Notifier { print }) => service::notify(print),
        _ => match (cli.stage, cli.install) {
            (Some(root), true) => install::stage(&root, None),
            (Some(root), false) => install::stage(&root, Some(cli.quarantine.unwrap_or(install::Keep::Keep))),
            (None, true) => install::install(),
            (None, false) => {
                let result = install::uninstall(cli.quarantine);
                #[cfg(windows)]
                if cli.wait {
                    install::wait(&result);
                }
                result
            }
        },
    }
}

fn main() -> ExitCode {
    #[cfg(windows)]
    if let Some(code) = install::tell() {
        return ExitCode::from(code);
    }
    let cli = Cli::parse();
    let result = match cli.action {
        Some(Action::Scan { paths, json, count }) => scan(&paths, json, count),
        Some(Action::CheckCommand { hook: true, .. }) => check_entered(),
        Some(Action::CheckCommand { command, .. }) => check_command(command),
        None if cli.r#try => preview::run(&cli.paths, cli.seconds.map(Duration::from_secs)),
        _ => other(cli),
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(message) => {
            eprintln!("{message}");
            ExitCode::from(2)
        }
    }
}

fn exit_code(verdict: Verdict) -> u8 {
    match verdict {
        Verdict::Clear => 0,
        Verdict::Dangerous => 1,
        Verdict::Unsure => 3,
    }
}

/// Uses the installed threat list if there is one. The guard's own, newer copy is private.
fn engine() -> Result<Engine, String> {
    if let Some(engine) = service::installed_engine() {
        return Ok(engine);
    }
    Engine::builtin().map_err(|e| e.to_string())
}

fn scan(paths: &[PathBuf], json: bool, count: bool) -> Result<u8, String> {
    if count {
        println!("{}", json!({"files": paths.iter().map(|path| Engine::count_files(path)).sum::<u64>()}));
    }
    let engine = engine()?;
    let (mut checked, mut skipped, mut worst) = (0u64, 0u64, Verdict::Clear);
    let mut kept_private = false;
    for root in paths {
        engine.scan_tree(root, &mut |path, result| match result {
            Ok(report) => {
                checked += 1;
                worst = worst.max(report.verdict());
                if json {
                    println!("{}", messages::file_json(path, &report));
                } else if report.verdict() != Verdict::Clear {
                    println!("{}\n", messages::file(path, &report));
                }
            }
            Err(error) => {
                skipped += 1;
                kept_private |= matches!(error, ScanError::KeptPrivate);
                if json {
                    println!("{}", json!({"path": path.to_string_lossy(), "error": error.to_string()}));
                } else {
                    println!(
                        "Not checked: {} ({})",
                        messages::safe(&path.to_string_lossy()),
                        messages::safe(&error.to_string())
                    );
                }
            }
        });
    }
    if !json {
        println!("{}", messages::scan_summary(checked, skipped, worst));
        if kept_private {
            println!("{}", messages::KEPT_PRIVATE);
        }
    }
    Ok(match worst {
        Verdict::Clear if skipped > 0 => 2,
        other => exit_code(other),
    })
}

fn from_input() -> Result<String, String> {
    let mut bytes = vec![];
    // One byte over the engine's limit is enough for it to say "too long".
    std::io::stdin().take(1_000_001).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// The longest a terminal waits before the command runs anyway.
const PATIENCE: Duration = Duration::from_millis(50);

fn check_entered() -> Result<u8, String> {
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        if let Ok(command) = from_input() {
            let report = analyze_command(&command);
            let _ = sender.send((command, report));
        }
    });
    let Ok((command, report)) = receiver.recv_timeout(PATIENCE) else {
        println!("{}", messages::NOT_IN_TIME);
        return Ok(0);
    };
    if let Some(message) = messages::entered_command(&report) {
        println!("{message}");
    }
    if report.verdict() != Verdict::Dangerous {
        return Ok(0);
    }
    service::tell_entered(command);
    Ok(1)
}

fn check_command(command: Option<String>) -> Result<u8, String> {
    let command = match command {
        Some(command) => command,
        None => from_input()?,
    };
    let report = analyze_command(&command);
    println!("{}", messages::typed_command(&report));
    Ok(exit_code(report.verdict()))
}
