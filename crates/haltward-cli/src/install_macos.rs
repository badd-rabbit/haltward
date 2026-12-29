//! Installing and uninstalling on macOS.
//!
//! The service runs as root, so its files live where only root can change them. `/Applications` is not
//! such a place: any admin's app can write there. It gets only the window and the uninstaller, which run without
//! special rights.

use super::{
    Keep, ask_about_quarantine, copy, copy_folder, folder, is_root, offer_shell, remove, wait_until_running,
    with_password, write,
};
use crate::{service, shell};
use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

/// Where the installed command finds its threat list.
pub const LIST: &str = "/Library/Application Support/Haltward/Haltward Guard.app/Contents/Resources/threats.pack";

const SERVICE: &str = "org.haltward.guard";
const WATCHDOG: &str = "org.haltward.watchdog";
const NOTIFIER: &str = "org.haltward.notifier";
/// The window's own bundle identifier, also given in `app/src-tauri/tauri.conf.json`.
const WINDOW: &str = "org.haltward.window";

const GUARD_APP: &str = "Haltward Guard.app";
const HELPER_APP: &str = "Haltward.app";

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
            app: base.join(GUARD_APP),
            helper: base.join(HELPER_APP),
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
        folder(&self.base)?;
        // Made beside the old copies, then swapped, so a failed copy never leaves half an app. Both are ready before
        // either is replaced, because this program can be inside one of them.
        let (fresh, fresh_helper) = (self.base.join("new.app"), self.base.join("new-helper.app"));
        remove(&fresh)?;
        remove(&fresh_helper)?;
        if let Some(parts) = parts(&here) {
            copy_folder(&parts.join(GUARD_APP), &fresh)?;
            copy_folder(&parts.join(HELPER_APP), &fresh_helper)?;
        } else {
            make_apps(&here, &fresh, &fresh_helper)?;
        }
        for (fresh, place) in [(&fresh, &self.app), (&fresh_helper, &self.helper)] {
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
        let parts = parts(here);
        let built = match &parts {
            Some(parts) => vec![parts.with_file_name("Haltward.app")],
            None => ["Haltward.app", "bundle/macos/Haltward.app"].map(|place| here.with_file_name(place)).into(),
        };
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
        if parts.is_none() {
            run("/usr/bin/codesign", &["--force", "--sign", "-", "--deep", &fresh.to_string_lossy()])?;
        }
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

/// Apps that were signed before release: beside this program's own app in a download, or already installed. They are
/// copied as they are, because signing them here would make them strangers to macOS, and it would ask again.
fn parts(here: &Path) -> Option<PathBuf> {
    here.ancestors().nth(4).filter(|folder| folder.join(GUARD_APP).is_dir()).map(Path::to_path_buf)
}

/// From programs that were just built.
fn make_apps(here: &Path, app: &Path, helper: &Path) -> io::Result<()> {
    let (guard, list) = (here.with_file_name("haltwardd"), here.with_file_name("threats.pack"));
    if !guard.is_file() {
        return Err(io::Error::other(format!("{} is missing. Build it first", guard.display())));
    }
    folder(&app.join("Contents/MacOS"))?;
    write(&app.join("Contents/Info.plist"), app_plist(SERVICE, "Haltward Guard", "haltwardd", ""), 0o644)?;
    icon(app, include_bytes!("../assets/haltward.icns"))?;
    copy(&guard, &app.join("Contents/MacOS/haltwardd"), 0o755)?;
    // Everything still works without the list, just with fewer things to recognise.
    if list.is_file() {
        copy(&list, &app.join("Contents/Resources/threats.pack"), 0o644)?;
    } else {
        println!("The threat list is not included here. Haltward downloads it when it can.");
    }
    folder(&helper.join("Contents/MacOS"))?;
    write(&helper.join("Contents/Info.plist"), app_plist(NOTIFIER, "Haltward", "haltward", REASONS), 0o644)?;
    icon(helper, include_bytes!("../assets/haltward.icns"))?;
    copy(here, &helper.join("Contents/MacOS/haltward"), 0o755)?;
    folder(&helper.join("Contents/Resources/shell"))?;
    for (name, script) in shell::SCRIPTS {
        write(&helper.join("Contents/Resources/shell").join(name), script, 0o644)?;
    }
    for app in [app, helper] {
        run("/usr/bin/codesign", &["--force", "--sign", "-", "--deep", &app.to_string_lossy()])?;
    }
    Ok(())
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

pub fn put_in_place() -> Result<(), String> {
    let layout = Layout::new(Path::new("/"));
    stop_services(&layout)?;
    layout.write().and_then(|()| start_services(&layout)).map_err(|e| e.to_string())?;
    wait_until_running()
}

/// Laid out like a download, so its own installer can put it back.
pub fn keep_copy(to: &Path) -> io::Result<()> {
    let layout = Layout::new(Path::new("/"));
    let parts = to.join("Parts");
    folder(to)?;
    copy_folder(&layout.app, &parts.join(GUARD_APP))?;
    copy_folder(&layout.helper, &parts.join(HELPER_APP))?;
    if is_window(&layout.window) {
        copy_folder(&layout.window, &to.join("Haltward.app"))?;
    }
    symlink("Parts/Haltward.app/Contents/MacOS/haltward", to.join("haltward"))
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
    if let Err(error) = put_in_place() {
        let layout = Layout::new(Path::new("/"));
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
    // The installed copy may have been deleted by hand, or be a new version that does not work, so fall back to the
    // one next to this program.
    let here = std::env::current_exe().and_then(|here| here.canonicalize()).unwrap_or_default();
    let beside = match parts(&here) {
        Some(parts) => parts.join(GUARD_APP).join("Contents/MacOS/haltwardd"),
        None => here.with_file_name("haltwardd"),
    };
    let mut result = Ok(());
    for guard in [layout.guard(), beside].iter().filter(|guard| guard.exists()) {
        result = run(&guard.to_string_lossy(), &["restore-dns"]);
        if result.is_ok() {
            break;
        }
    }
    result.map_err(|why| format!("Nothing was removed, because your DNS settings are not back yet. {why}"))?;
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

fn run(program: &str, args: &[&str]) -> io::Result<()> {
    let output = Command::new(program).args(args).output()?;
    if output.status.success() {
        return Ok(());
    }
    Err(io::Error::other(String::from_utf8_lossy(&output.stderr).trim().to_string()))
}

/// Whether this is Haltward's window, and not something else with the same name.
fn is_window(app: &Path) -> bool {
    fs::read(app.join("Contents/Info.plist"))
        .is_ok_and(|plist| plist.windows(WINDOW.len()).any(|part| part == WINDOW.as_bytes()))
}

fn icon(app: &Path, image: &[u8]) -> io::Result<()> {
    folder(&app.join("Contents/Resources"))?;
    write(&app.join("Contents/Resources/icon.icns"), image, 0o644)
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
