//! Installing and uninstalling on macOS.
//!
//! The service runs as root, so its files live where only root can change them. `/Applications` is not
//! such a place: any admin's app can write there. It gets only the window and the uninstaller, which run without
//! special rights.

use crate::{service, shell};
use haltward_ipc::{Client, GuardState, Request, Response};
use std::fs::{self, Permissions};
use std::io::{self, BufRead, IsTerminal, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

const SERVICE: &str = "org.haltward.guard";
const WATCHDOG: &str = "org.haltward.watchdog";
const NOTIFIER: &str = "org.haltward.notifier";
/// The window's own bundle identifier, also given in `app/src-tauri/tauri.conf.json`.
const WINDOW: &str = "org.haltward.window";

#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Keep {
    /// Leave quarantined files where they are.
    Keep,
    /// Delete quarantined files for good.
    Delete,
}

/// Every path Haltward creates. `root` is `/`, or a test folder.
struct Layout {
    base: PathBuf,
    /// The guard. Runs as root.
    app: PathBuf,
    /// Runs in each person's account. An app of its own, so macOS can ask about it by name.
    helper: PathBuf,
    service: PathBuf,
    watchdog: PathBuf,
    notifier: PathBuf,
    /// Shows the menu bar icon at sign-in.
    opener: PathBuf,
    window: PathBuf,
    uninstaller: PathBuf,
    link: PathBuf,
}

impl Layout {
    fn new(root: &Path) -> Self {
        let base = root.join("Library/Application Support/Haltward");
        Self {
            app: base.join("Haltward Guard.app"),
            helper: base.join("Haltward.app"),
            base,
            service: root.join(format!("Library/LaunchDaemons/{SERVICE}.plist")),
            watchdog: root.join(format!("Library/LaunchDaemons/{WATCHDOG}.plist")),
            notifier: root.join(format!("Library/LaunchAgents/{NOTIFIER}.plist")),
            opener: root.join(format!("Library/LaunchAgents/{WINDOW}.plist")),
            window: root.join("Applications/Haltward.app"),
            uninstaller: root.join("Applications/Uninstall Haltward.app"),
            link: root.join("usr/local/bin/haltward"),
        }
    }

    fn guard(&self) -> PathBuf {
        self.app.join("Contents/MacOS/haltwardd")
    }

    fn cli(&self) -> PathBuf {
        self.helper.join("Contents/MacOS/haltward")
    }

    fn write(&self) -> io::Result<()> {
        let here = std::env::current_exe()?.canonicalize()?;
        // When the installed copy installs itself again, the other files are inside the guard.
        let find = |name: &str, installed: PathBuf| {
            Some(here.with_file_name(name)).filter(|file| file.is_file()).unwrap_or(installed)
        };
        let guard = find("haltwardd", self.guard());
        let list = find("threats.pack", self.app.join("Contents/Resources/threats.pack"));
        if !guard.is_file() {
            return Err(io::Error::other(format!("{} is missing. Build it first", guard.display())));
        }
        folder(&self.base)?;
        // Build beside the old copy, then swap, so a failed copy never leaves half an app.
        let fresh = self.base.join("new.app");
        remove(&fresh)?;
        folder(&fresh.join("Contents/MacOS"))?;
        write(&fresh.join("Contents/Info.plist"), app_plist(SERVICE, "Haltward Guard", "haltwardd", ""), 0o644)?;
        icon(&fresh, include_bytes!("../assets/haltward.icns"))?;
        copy(&guard, &fresh.join("Contents/MacOS/haltwardd"), 0o755)?;
        // Everything still works without the list, just with fewer things to recognise.
        if list.is_file() {
            copy(&list, &fresh.join("Contents/Resources/threats.pack"), 0o644)?;
        } else {
            println!("The threat list is not included here. Haltward downloads it when it can.");
        }
        // Both are ready before either is replaced, because this program can be inside one of them.
        let fresh_helper = self.base.join("new-helper.app");
        remove(&fresh_helper)?;
        folder(&fresh_helper.join("Contents/MacOS"))?;
        write(&fresh_helper.join("Contents/Info.plist"), app_plist(NOTIFIER, "Haltward", "haltward", REASONS), 0o644)?;
        icon(&fresh_helper, include_bytes!("../assets/haltward.icns"))?;
        copy(&here, &fresh_helper.join("Contents/MacOS/haltward"), 0o755)?;
        folder(&fresh_helper.join("Contents/Resources/shell"))?;
        for (name, script) in shell::SCRIPTS {
            write(&fresh_helper.join("Contents/Resources/shell").join(name), script, 0o644)?;
        }
        for (fresh, place) in [(&fresh, &self.app), (&fresh_helper, &self.helper)] {
            run("/usr/bin/codesign", &["--force", "--sign", "-", "--deep", &fresh.to_string_lossy()])?;
            remove(place)?;
            fs::rename(fresh, place)?;
        }

        self.write_window(&here)?;

        // Built where only root can write, then moved into place in one step.
        let fresh = self.base.join("new-uninstaller.app");
        remove(&fresh)?;
        folder(&fresh.join("Contents/MacOS"))?;
        let plist = app_plist("org.haltward.uninstaller", "Uninstall Haltward", "uninstall", "");
        write(&fresh.join("Contents/Info.plist"), plist, 0o644)?;
        icon(&fresh, include_bytes!("../assets/uninstall.icns"))?;
        write(&fresh.join("Contents/MacOS/uninstall"), UNINSTALLER, 0o755)?;
        fs::create_dir_all(self.uninstaller.parent().unwrap_or(&self.base))?;
        remove(&self.uninstaller)?;
        fs::rename(&fresh, &self.uninstaller)?;

        for path in [&self.service, &self.notifier, &self.link] {
            fs::create_dir_all(path.parent().unwrap_or(&self.base))?;
        }
        let (guard, cli) = (self.guard(), self.cli());
        write(&self.service, launch_plist(SERVICE, &[&guard.to_string_lossy()], "", true), 0o644)?;
        write(&self.watchdog, launch_plist(WATCHDOG, &[&guard.to_string_lossy(), "watchdog"], "", true), 0o644)?;
        let session = "\n  <key>LimitLoadToSessionType</key><string>Aqua</string>";
        write(&self.notifier, launch_plist(NOTIFIER, &[&cli.to_string_lossy(), "notifier"], session, true), 0o644)?;
        // Never replace something else that happens to use the name.
        if self.owns_link() {
            remove(&self.link)?;
        }
        if self.link.symlink_metadata().is_err() {
            symlink(&cli, &self.link)?;
        }
        Ok(())
    }

    /// The window is optional: building it takes more tools than the guard.
    fn write_window(&self, here: &Path) -> io::Result<()> {
        let built = ["Haltward.app", "bundle/macos/Haltward.app"].map(|place| here.with_file_name(place));
        let Some(built) = built.iter().find(|app| is_window(app)) else {
            if !is_window(&self.window) {
                println!("The Haltward window is not built yet, so only the guard and the terminal command are here.");
            }
            return Ok(());
        };
        if self.window.symlink_metadata().is_ok() && !is_window(&self.window) {
            println!("Another app is called {}, so the Haltward window was left out.", self.window.display());
            return Ok(());
        }
        let fresh = self.base.join("new-window.app");
        remove(&fresh)?;
        copy_folder(built, &fresh)?;
        run("/usr/bin/codesign", &["--force", "--sign", "-", "--deep", &fresh.to_string_lossy()])?;
        fs::create_dir_all(self.window.parent().unwrap_or(&self.base))?;
        remove(&self.window)?;
        fs::rename(&fresh, &self.window)?;
        let program = self.window.join("Contents/MacOS/haltward-window");
        let session = "\n  <key>LimitLoadToSessionType</key><string>Aqua</string>";
        fs::create_dir_all(self.opener.parent().unwrap_or(&self.base))?;
        write(&self.opener, launch_plist(WINDOW, &[&program.to_string_lossy(), "--hidden"], session, false), 0o644)
    }

    fn erase(&self, keep: Keep) -> io::Result<()> {
        for path in [&self.service, &self.watchdog, &self.notifier, &self.opener, &self.uninstaller] {
            remove(path)?;
        }
        if is_window(&self.window) {
            remove(&self.window)?;
        }
        if self.owns_link() {
            remove(&self.link)?;
        }
        match keep {
            Keep::Delete => remove(&self.base),
            Keep::Keep => {
                for entry in fs::read_dir(&self.base).into_iter().flatten().flatten() {
                    if entry.file_name() != "data" {
                        remove(&entry.path())?;
                    }
                }
                for entry in fs::read_dir(self.base.join("data")).into_iter().flatten().flatten() {
                    if entry.file_name() != "quarantine" {
                        remove(&entry.path())?;
                    }
                }
                Ok(())
            }
        }
    }

    /// Earlier versions kept the program elsewhere in the same folder.
    fn owns_link(&self) -> bool {
        fs::read_link(&self.link).is_ok_and(|to| to.starts_with(&self.base))
    }

    fn quarantined(&self) -> usize {
        fs::read_dir(self.base.join("data/quarantine")).map_or(0, Iterator::count)
    }
}

/// For tests: lays out or removes the files under `root` without starting anything.
pub fn stage(root: &Path, remove_again: Option<Keep>) -> Result<u8, String> {
    let layout = Layout::new(root);
    match remove_again {
        None => layout.write(),
        Some(keep) => layout.erase(keep),
    }
    .map_err(|e| e.to_string())?;
    Ok(0)
}

pub fn install() -> Result<u8, String> {
    if !is_root() {
        println!("Haltward needs your password to install a background guard.");
        let code = with_password(&["--install"])?;
        if code == 0 {
            offer_shell(&Layout::new(Path::new("/")).cli());
        }
        return Ok(code);
    }
    let layout = Layout::new(Path::new("/"));
    stop_services(&layout)?;
    let started = layout.write().and_then(|()| start_services(&layout));
    if let Err(error) = started.map_err(|e| e.to_string()).and_then(|()| wait_until_running()) {
        stop_services(&layout)?;
        let undone = layout.erase(Keep::Keep);
        let result =
            if undone.is_ok() { "What was copied has been removed again." } else { "Some files could not be removed." };
        return Err(format!("Haltward was not installed: {error}. {result}"));
    }
    println!("Haltward is installed and running.\nTo remove it, open \"Uninstall Haltward\" in Applications.");
    println!("If macOS asks whether Haltward may look in Downloads and Desktop, click Allow.\n");
    // Opening folders takes the guard a moment.
    std::thread::sleep(Duration::from_secs(3));
    service::status().map(|_| 0)
}

pub fn uninstall(choice: Option<Keep>) -> Result<u8, String> {
    if !is_root() {
        println!("Haltward needs your password to remove its background guard.");
        return with_password(match choice {
            None => &["--uninstall"],
            Some(Keep::Keep) => &["--uninstall", "--quarantine", "keep"],
            Some(Keep::Delete) => &["--uninstall", "--quarantine", "delete"],
        });
    }
    let layout = Layout::new(Path::new("/"));
    let held = layout.quarantined();
    let keep = match choice {
        // An empty quarantine is not worth leaving a folder behind for.
        _ if held == 0 => Keep::Delete,
        Some(choice) => choice,
        None => ask_about_quarantine(held),
    };
    // Stops here if the DNS settings cannot be restored, because removing Haltward would cut the connection.
    stop_services(&layout)?;
    // Only the person at the screen is known here. For anyone else, the line finds no script and does nothing.
    if let Some(person) = person().filter(|_| layout.cli().exists()) {
        let as_person = ["-H", "-u", &format!("#{person}"), "--"];
        let _ = Command::new("/usr/bin/sudo").args(as_person).arg(layout.cli()).args(["shell", "off"]).output();
    }
    layout.erase(keep).map_err(|e| format!("Some files could not be removed: {e}"))?;
    let _ = fs::remove_file(haltward_ipc::SOCKET);
    println!("Haltward was removed.");
    if keep == Keep::Keep && held > 0 {
        println!("Quarantined files are still in {}.", layout.base.join("data/quarantine").display());
    }
    Ok(0)
}

/// Asked as the person, not as root, because it changes their own profile.
fn offer_shell(cli: &Path) {
    if !io::stdin().is_terminal() || shell::is_on() {
        return;
    }
    println!("\nHaltward can also check each command when you press Enter, before it runs.");
    println!("This adds one line to your terminal's settings. \"haltward shell off\" removes it.");
    print!("Turn it on? [y/N] ");
    let _ = io::stdout().flush();
    let mut answer = String::new();
    let _ = io::stdin().lock().read_line(&mut answer);
    if matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        let _ = Command::new(cli).args(["shell", "on"]).status();
    }
}

fn ask_about_quarantine(held: usize) -> Keep {
    if !io::stdin().is_terminal() {
        return Keep::Keep;
    }
    print!("Quarantine holds {held} dangerous file(s). Type \"delete\" to delete them, or press Return to keep them: ");
    let _ = io::stdout().flush();
    let mut answer = String::new();
    let _ = io::stdin().lock().read_line(&mut answer);
    if answer.trim().eq_ignore_ascii_case("delete") { Keep::Delete } else { Keep::Keep }
}

pub fn is_root() -> bool {
    rustix::process::geteuid().is_root()
}

pub fn with_password(args: &[&str]) -> Result<u8, String> {
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let status = Command::new("/usr/bin/sudo").arg("--").arg(me).args(args).status().map_err(|e| e.to_string())?;
    Ok(status.code().and_then(|c| u8::try_from(c).ok()).unwrap_or(2))
}

/// The person at the screen, even when this runs as root.
fn person() -> Option<u32> {
    let sudo = std::env::var("SUDO_UID").ok().and_then(|id| id.parse().ok());
    sudo.or_else(|| fs::metadata("/dev/console").ok().map(|m| m.uid())).filter(|id| *id != 0)
}

fn stop_services(layout: &Layout) -> Result<(), String> {
    let quiet = |target: String| {
        let _ = Command::new("/bin/launchctl").args(["bootout", &target]).output();
    };
    quiet(format!("system/{SERVICE}"));
    // The installed copy may have been deleted by hand, so fall back to the one next to this program.
    let beside = std::env::current_exe().map(|here| here.with_file_name("haltwardd")).unwrap_or_default();
    if let Some(guard) = [layout.guard(), beside].into_iter().find(|guard| guard.exists()) {
        let output = Command::new(guard).arg("restore-dns").output().map_err(|e| e.to_string())?;
        if !output.status.success() {
            let why = String::from_utf8_lossy(&output.stderr);
            return Err(format!("Nothing was removed, because your DNS settings are not back yet. {}", why.trim()));
        }
    }
    quiet(format!("system/{WATCHDOG}"));
    if let Some(person) = person() {
        quiet(format!("gui/{person}/{NOTIFIER}"));
        quiet(format!("gui/{person}/{WINDOW}"));
    }
    Ok(())
}

fn start_services(layout: &Layout) -> io::Result<()> {
    // The watchdog first, so the DNS settings are never changed without it.
    bootstrap("system", &layout.watchdog)?;
    bootstrap("system", &layout.service)?;
    if let Some(person) = person() {
        // Without a signed-in screen this fails, and the notifier starts at the next sign-in instead.
        let _ = bootstrap(&format!("gui/{person}"), &layout.notifier);
        if layout.opener.exists() {
            let _ = bootstrap(&format!("gui/{person}"), &layout.opener);
        }
    }
    Ok(())
}

fn bootstrap(domain: &str, plist: &Path) -> io::Result<()> {
    let mut result = Ok(());
    // launchd refuses for a moment while an older copy is still closing.
    for _ in 0..10 {
        result = run("/bin/launchctl", &["bootstrap", domain, &plist.to_string_lossy()]);
        if result.is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    result
}

fn wait_until_running() -> Result<(), String> {
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(20) {
        let answer = Client::connect(Path::new(haltward_ipc::SOCKET)).and_then(|mut c| c.ask(&Request::Status));
        if let Ok(Response::Status(status)) = answer
            // Files also waits for the helper, which only starts once someone is signed in.
            && status.guards.iter().all(|g| g.state != GuardState::Failed || g.name == "Files")
        {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Err("the background guard did not start".into())
}

fn run(program: &str, args: &[&str]) -> io::Result<()> {
    let output = Command::new(program).args(args).output()?;
    if output.status.success() {
        return Ok(());
    }
    Err(io::Error::other(String::from_utf8_lossy(&output.stderr).trim().to_string()))
}

fn folder(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)?;
    fs::set_permissions(path, Permissions::from_mode(0o755))
}

/// Writes a new file, so it belongs to the administrator. `fs::copy` would keep the owner on macOS, and anyone
/// able to change these programs could run anything as an administrator.
fn copy(from: &Path, to: &Path, mode: u32) -> io::Result<()> {
    io::copy(&mut fs::File::open(from)?, &mut fs::File::create_new(to)?)?;
    fs::set_permissions(to, Permissions::from_mode(mode))
}

/// Whether this is Haltward's window, and not something else with the same name.
fn is_window(app: &Path) -> bool {
    fs::read(app.join("Contents/Info.plist"))
        .is_ok_and(|plist| plist.windows(WINDOW.len()).any(|part| part == WINDOW.as_bytes()))
}

/// Like `copy`, for a folder of files. An app with anything else inside is not one we built.
fn copy_folder(from: &Path, to: &Path) -> io::Result<()> {
    folder(to)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let (kind, to) = (entry.file_type()?, to.join(entry.file_name()));
        if kind.is_dir() {
            copy_folder(&entry.path(), &to)?;
        } else if kind.is_file() {
            let runs = entry.metadata()?.mode() & 0o100 != 0;
            copy(&entry.path(), &to, if runs { 0o755 } else { 0o644 })?;
        } else {
            return Err(io::Error::other(format!("{} is not an ordinary file", entry.path().display())));
        }
    }
    Ok(())
}

fn icon(app: &Path, image: &[u8]) -> io::Result<()> {
    folder(&app.join("Contents/Resources"))?;
    write(&app.join("Contents/Resources/icon.icns"), image, 0o644)
}

fn write(path: &Path, text: impl AsRef<[u8]>, mode: u32) -> io::Result<()> {
    fs::write(path, text)?;
    fs::set_permissions(path, Permissions::from_mode(mode))
}

fn remove(path: &Path) -> io::Result<()> {
    let result = match path.symlink_metadata() {
        Ok(info) if info.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(error) => Err(error),
    };
    result.or_else(|error| if error.kind() == io::ErrorKind::NotFound { Ok(()) } else { Err(error) })
}

fn plist(body: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>{body}\n</dict>\n</plist>\n"
    )
}

/// What macOS shows when it asks people whether Haltward may look.
const REASONS: &str = "\n  <key>NSDownloadsFolderUsageDescription</key><string>Haltward checks new downloads for malware.</string>\n  <key>NSDesktopFolderUsageDescription</key><string>Haltward checks new files on your Desktop for malware.</string>";

fn app_plist(id: &str, name: &str, program: &str, extra: &str) -> String {
    let version = env!("CARGO_PKG_VERSION");
    plist(&format!(
        "\n  <key>CFBundleIdentifier</key><string>{id}</string>\n  <key>CFBundleName</key><string>{name}</string>\n  <key>CFBundleExecutable</key><string>{program}</string>\n  <key>CFBundleIconFile</key><string>icon</string>\n  <key>CFBundlePackageType</key><string>APPL</string>\n  <key>CFBundleShortVersionString</key><string>{version}</string>\n  <key>LSUIElement</key><true/>{extra}"
    ))
}

fn launch_plist(label: &str, command: &[&str], extra: &str, keep: bool) -> String {
    let escape = |text: &str| text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    let command: String = command.iter().map(|part| format!("<string>{}</string>", escape(part))).collect();
    plist(&format!(
        "\n  <key>Label</key><string>{label}</string>\n  <key>ProgramArguments</key><array>{command}</array>\n  <key>RunAtLoad</key><true/>\n  <key>KeepAlive</key><{keep}/>{extra}"
    ))
}

const UNINSTALLER: &str = r#"#!/bin/sh
exec /usr/bin/osascript <<'SCRIPT'
display dialog "Remove Haltward from this Mac? Your computer will no longer be watched. Quarantined files are kept." buttons {"Cancel", "Remove"} default button "Cancel" cancel button "Cancel" with title "Uninstall Haltward"
do shell script "'/Library/Application Support/Haltward/Haltward.app/Contents/MacOS/haltward' --uninstall --quarantine keep" with administrator privileges
display dialog "Haltward was removed." buttons {"OK"} default button "OK" with title "Uninstall Haltward"
SCRIPT
"#;
