#[cfg(target_os = "macos")]
mod install;
mod messages;
mod preview;
#[cfg(target_os = "macos")]
mod service;

use clap::{Parser, Subcommand};
use haltward_engine::{Engine, Verdict, analyze_command};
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
    /// What to do with quarantined files when uninstalling. Asks if not given.
    #[cfg(target_os = "macos")]
    #[arg(long, requires = "uninstall", value_name = "CHOICE")]
    quarantine: Option<install::Keep>,
    /// For tests: write or remove files under this folder, and start nothing.
    #[cfg(target_os = "macos")]
    #[arg(long, hide = true, value_name = "FOLDER")]
    stage: Option<PathBuf>,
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
    },
    /// Judge a command without running it. Reads it from standard input if not given.
    CheckCommand { command: Option<String> },
    /// Show what is protecting this computer.
    Status,
    /// Show what Haltward found and did.
    #[cfg(target_os = "macos")]
    History,
    /// List, restore or delete quarantined files.
    #[cfg(target_os = "macos")]
    Quarantine {
        #[command(subcommand)]
        action: Option<QuarantineAction>,
    },
    /// Turn website checking on or off, or allow one website.
    #[cfg(target_os = "macos")]
    Links {
        #[command(subcommand)]
        action: LinksAction,
    },
    /// Shows notifications. Started by the system.
    #[cfg(target_os = "macos")]
    #[command(hide = true)]
    Notifier {
        #[arg(long)]
        print: bool,
    },
}

#[cfg(target_os = "macos")]
#[derive(Subcommand)]
enum QuarantineAction {
    /// Put a file back where it was. It will not be quarantined again.
    Restore { number: String },
    /// Delete a file for good.
    Delete { number: String },
}

#[cfg(target_os = "macos")]
#[derive(Subcommand)]
enum LinksAction {
    On,
    Off,
    /// Never block this website, for example example.com.
    Allow {
        site: String,
    },
}

#[cfg(target_os = "macos")]
fn links(action: LinksAction) -> Result<u8, String> {
    use haltward_ipc::Request;
    if !install::is_root() && std::env::var_os("HALTWARD_SOCKET").is_none() {
        println!("Changing protection needs your password.");
        return install::with_password(&match &action {
            LinksAction::On => vec!["links", "on"],
            LinksAction::Off => vec!["links", "off"],
            LinksAction::Allow { site } => vec!["links", "allow", "--", site],
        });
    }
    service::act(&match action {
        LinksAction::On => Request::Links { on: true },
        LinksAction::Off => Request::Links { on: false },
        LinksAction::Allow { site } => Request::AllowSite { site },
    })
}

#[cfg(target_os = "macos")]
fn other(cli: Cli) -> Result<u8, String> {
    use haltward_ipc::Request;
    match cli.action {
        Some(Action::Status) => service::status(),
        Some(Action::History) => service::history(),
        Some(Action::Quarantine { action: None }) => service::quarantine(),
        Some(Action::Quarantine { action: Some(QuarantineAction::Restore { number }) })
            if !install::is_root() && std::env::var_os("HALTWARD_SOCKET").is_none() =>
        {
            println!("Restoring a dangerous file needs your password.");
            install::with_password(&["quarantine", "restore", &number])
        }
        Some(Action::Quarantine { action: Some(QuarantineAction::Restore { number }) }) => {
            service::act(&Request::Restore { id: number })
        }
        Some(Action::Quarantine { action: Some(QuarantineAction::Delete { number }) }) => {
            service::act(&Request::Delete { id: number })
        }
        Some(Action::Links { action }) => links(action),
        Some(Action::Notifier { print }) => service::notify(print),
        _ => match (cli.stage, cli.install) {
            (Some(root), true) => install::stage(&root, None),
            (Some(root), false) => install::stage(&root, Some(cli.quarantine.unwrap_or(install::Keep::Keep))),
            (None, true) => install::install(),
            (None, false) => install::uninstall(cli.quarantine),
        },
    }
}

#[cfg(not(target_os = "macos"))]
fn other(cli: Cli) -> Result<u8, String> {
    if let Some(Action::Status) = cli.action {
        println!("{}", messages::STATUS);
        return Ok(0);
    }
    Err(messages::NOT_YET.into())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.action {
        Some(Action::Scan { paths, json }) => scan(&paths, json),
        Some(Action::CheckCommand { command }) => check_command(command),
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

pub fn scan(paths: &[PathBuf], json: bool) -> Result<u8, String> {
    let engine = Engine::builtin().map_err(|e| e.to_string())?;
    let (mut checked, mut skipped, mut worst) = (0u64, 0u64, Verdict::Clear);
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
    }
    Ok(match worst {
        Verdict::Clear if skipped > 0 => 2,
        other => exit_code(other),
    })
}

fn check_command(command: Option<String>) -> Result<u8, String> {
    let command = match command {
        Some(command) => command,
        None => {
            let mut bytes = vec![];
            // One byte over the engine's limit is enough for it to say "too long".
            std::io::stdin().take(1_000_001).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
            String::from_utf8_lossy(&bytes).into_owned()
        }
    };
    let report = analyze_command(&command);
    println!("{}", messages::typed_command(&report));
    Ok(exit_code(report.verdict()))
}
