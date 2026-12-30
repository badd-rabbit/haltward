//! Installing and uninstalling on Debian, Ubuntu and systems made from them.
//!
//! Haltward is an ordinary package. `--install` builds one from the programs next to it and hands it to the
//! package manager, so removing it works like for any other app, also without this program.

use super::{
    Keep, ask_about_quarantine, copy, copy_folder, folder, is_root, offer_shell, remove, wait_until_running,
    with_password, write,
};
use crate::{service, shell};
use std::fs::{self, DirBuilder};
use std::io;
use std::os::unix::fs::{DirBuilderExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Everything Haltward runs. Only the administrator can change it.
const HOME: &str = "usr/lib/haltward";
/// Where the installed command finds its threat list.
pub const LIST: &str = "/usr/lib/haltward/threats.pack";
const QUARANTINE: &str = "/var/lib/haltward/quarantine";
const NO_PACKAGES: &str = "Haltward can install itself on Ubuntu, Debian and systems made from them. This one has no apt.\nYou can still use `haltward --try`, `haltward scan` and `haltward check-command`.";

/// Writes the content of the package under `root`.
fn lay_out(root: &Path) -> io::Result<()> {
    let here = std::env::current_exe()?.canonicalize()?;
    let find = |name: &str| here.with_file_name(name);
    let guard = find("haltwardd");
    if !guard.is_file() {
        return Err(io::Error::other(format!("{} is missing. Build it first", guard.display())));
    }
    let put = |place: &str, text: &[u8], mode: u32| {
        let place = root.join(place);
        folders(root, place.parent().unwrap_or(root))?;
        write(&place, text, mode)
    };
    folders(root, &root.join(HOME))?;
    let home = root.join(HOME);
    copy(&here, &home.join("haltward"), 0o755)?;
    copy(&guard, &home.join("haltwardd"), 0o755)?;
    // Everything still works without the list, just with fewer things to recognise.
    if find("threats.pack").is_file() {
        copy(&find("threats.pack"), &home.join("threats.pack"), 0o644)?;
    } else {
        println!("The threat list is not included here. Haltward downloads it when it can.");
    }
    for (name, script) in shell::SCRIPTS {
        put(&format!("{HOME}/shell/{name}"), script.as_bytes(), 0o644)?;
    }
    folders(root, &root.join("usr/bin"))?;
    symlink("../lib/haltward/haltward", root.join("usr/bin/haltward"))?;
    put("usr/lib/systemd/system/haltward.service", GUARD.as_bytes(), 0o644)?;
    put("usr/lib/systemd/system/haltward-watchdog.service", WATCHDOG.as_bytes(), 0o644)?;
    put("usr/lib/systemd/user/haltward-notifier.service", NOTIFIER.as_bytes(), 0o644)?;
    put("usr/share/polkit-1/actions/org.haltward.policy", POLICY.as_bytes(), 0o644)?;
    put("usr/share/icons/hicolor/512x512/apps/org.haltward.window.png", ICON, 0o644)?;
    put("usr/share/doc/haltward/copyright", COPYRIGHT.as_bytes(), 0o644)?;

    // The window is optional: building it takes more tools than the guard.
    let window = find("haltward-window");
    if window.is_file() {
        copy(&window, &home.join("haltward-window"), 0o755)?;
        put("usr/share/applications/org.haltward.window.desktop", launcher("", "").as_bytes(), 0o644)?;
        let opener = launcher(" --hidden", "NoDisplay=true\nX-GNOME-Autostart-enabled=true\n");
        put("etc/xdg/autostart/org.haltward.window.desktop", opener.as_bytes(), 0o644)?;
    } else {
        println!("The Haltward window is not built yet, so only the guard and the terminal command are here.");
    }

    let control = control(window.is_file(), size(root)? / 1024)?;
    put("DEBIAN/control", control.as_bytes(), 0o644)?;
    put("DEBIAN/postinst", AFTER_INSTALL.as_bytes(), 0o755)?;
    put("DEBIAN/prerm", BEFORE_REMOVE.as_bytes(), 0o755)?;
    put("DEBIAN/postrm", AFTER_REMOVE.as_bytes(), 0o755)
}

/// Every folder on the way gets ordinary permissions, whatever the person's own default is.
fn folders(root: &Path, path: &Path) -> io::Result<()> {
    let inside = path.strip_prefix(root).map_err(io::Error::other)?;
    let mut place = root.to_path_buf();
    folder(&place)?;
    for part in inside.components() {
        place.push(part);
        folder(&place)?;
    }
    Ok(())
}

fn size(folder: &Path) -> io::Result<u64> {
    let mut total = 0;
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        let info = entry.path().symlink_metadata()?;
        total += if info.is_dir() { size(&entry.path())? } else { info.len() };
    }
    Ok(total)
}

fn control(window: bool, kilobytes: u64) -> io::Result<String> {
    let machine = Command::new("/usr/bin/dpkg").arg("--print-architecture").output()?;
    let machine = String::from_utf8_lossy(&machine.stdout).trim().to_string();
    let version = env!("CARGO_PKG_VERSION");
    let window =
        if window { ", libwebkit2gtk-4.1-0, libgtk-3-0t64 | libgtk-3-0, libayatana-appindicator3-1" } else { "" };
    Ok(format!(
        "Package: haltward\nVersion: {version}\nArchitecture: {machine}\nMaintainer: The Haltward project <noreply@github.com>\n\
         Installed-Size: {kilobytes}\nDepends: libc6, systemd, curl, pkexec | policykit-1{window}\n\
         Recommends: systemd-resolved, libnotify-bin\nSection: utils\nPriority: optional\n\
         Homepage: https://github.com/badd-rabbit/haltward\n\
         Description: Quiet guard against malicious files, links and commands\n \
         Haltward runs in the background. It stops dangerous commands, locks away\n \
         known malware and refuses websites that steal passwords or money.\n"
    ))
}

/// Writes the package to `file`.
fn pack(work: &Path, file: &Path) -> Result<(), String> {
    let root = work.join("package");
    remove(&root).and_then(|()| lay_out(&root)).map_err(|e| e.to_string())?;
    // zstd at its usual level: the default takes far longer and saves little.
    tool("/usr/bin/dpkg-deb", |c| c.args(["--root-owner-group", "-Zzstd", "-z6", "--build"]).arg(&root).arg(file))?;
    remove(&root).map_err(|e| e.to_string())
}

/// Writes the package without installing it, for people who install packages their own way.
pub fn package(file: &Path) -> Result<u8, String> {
    if !Path::new("/usr/bin/dpkg-deb").exists() {
        return Err(NO_PACKAGES.into());
    }
    let work = file.with_extension("work");
    DirBuilder::new().mode(0o700).create(&work).map_err(|e| format!("{}: {e}", work.display()))?;
    let result = pack(&work, file);
    remove(&work).map_err(|e| e.to_string())?;
    result?;
    println!("Wrote {}.", file.display());
    Ok(0)
}

/// For tests: writes or removes the files under `root` without starting anything.
pub fn stage(root: &Path, remove_again: Option<Keep>) -> Result<u8, String> {
    match remove_again {
        None => remove(root).and_then(|()| lay_out(root)),
        Some(_) => remove(root),
    }
    .map_err(|e| e.to_string())?;
    Ok(0)
}

fn install_package() -> Result<(), String> {
    // Only root can write here, so nobody can swap the package before it is installed.
    let work = PathBuf::from("/run/haltward-install");
    remove(&work).and_then(|()| DirBuilder::new().mode(0o700).create(&work)).map_err(|e| e.to_string())?;
    let file = work.join("haltward.deb");
    let result = pack(&work, &file)
        .and_then(|()| apt(|c| c.args(["install", "-y", "--reinstall", "--allow-downgrades"]).arg(&file)));
    let _ = remove(&work);
    result
}

pub fn put_in_place() -> Result<(), String> {
    install_package()?;
    wait_until_running()
}

/// The programs lie side by side, as in a download, so its own installer can put it back.
pub fn keep_copy(to: &Path) -> io::Result<()> {
    copy_folder(&Path::new("/").join(HOME), to)
}

pub fn install() -> Result<u8, String> {
    if !["/usr/bin/apt-get", "/usr/bin/dpkg-deb", "/usr/bin/systemctl"].iter().all(|tool| Path::new(tool).exists()) {
        return Err(NO_PACKAGES.into());
    }
    if !is_root() {
        println!("Haltward needs your password to install a background guard.");
        let code = with_password(&["--install"])?;
        if code == 0 {
            offer_shell(Path::new("/usr/bin/haltward"));
        }
        return Ok(code);
    }
    if std::env::current_exe().is_ok_and(|here| here.starts_with(Path::new("/").join(HOME))) {
        return Err("Haltward is already installed. To install another version, run that version.".into());
    }
    println!("Installing. This can take a minute.");
    install_package().map_err(|why| format!("Haltward was not installed. {why}"))?;
    if let Err(error) = wait_until_running() {
        let undone = apt(|c| c.args(["remove", "-y", "haltward"]));
        let result =
            if undone.is_ok() { "It has been removed again." } else { "Remove it with: sudo apt remove haltward" };
        return Err(format!("Haltward was not installed: {error}. {result}"));
    }
    println!("Haltward is installed and running.\nTo remove it, use your software app or `haltward --uninstall`.\n");
    service::status().map(|_| 0)
}

pub fn uninstall(choice: Option<Keep>) -> Result<u8, String> {
    if !Path::new("/").join(HOME).exists() {
        return Err("Haltward is not installed.".into());
    }
    if !is_root() {
        println!("Haltward needs your password to remove its background guard.");
        let code = with_password(match choice {
            None => &["--uninstall"],
            Some(Keep::Keep) => &["--uninstall", "--quarantine", "keep"],
            Some(Keep::Delete) => &["--uninstall", "--quarantine", "delete"],
        })?;
        return Ok(code);
    }
    let held = fs::read_dir(QUARANTINE).map_or(0, Iterator::count);
    let keep = choice.unwrap_or_else(|| if held == 0 { Keep::Delete } else { ask_about_quarantine(held) });
    // Only the person who asked is known here. For anyone else, the line finds no script and does nothing.
    let person = ["SUDO_UID", "PKEXEC_UID"].iter().find_map(|name| std::env::var(name).ok()?.parse::<u32>().ok());
    if let Some(person) = person.filter(|person| *person != 0) {
        let as_person = ["-n", "-H", "-u", &format!("#{person}"), "--", "/usr/bin/haltward", "shell", "off"];
        let _ = Command::new("/usr/bin/sudo").args(as_person).output();
    }
    let word = if keep == Keep::Delete { "purge" } else { "remove" };
    apt(|c| c.args([word, "-y", "haltward"])).map_err(|why| format!("Haltward was not removed. {why}"))?;
    println!("Haltward was removed.");
    if keep == Keep::Keep && held > 0 {
        println!("Quarantined files are still in {QUARANTINE}.");
    }
    Ok(0)
}

/// Only one program can install at a time, and system updates run by themselves. So wait up to ten minutes for a turn.
fn apt(prepare: impl FnOnce(&mut Command) -> &mut Command) -> Result<(), String> {
    tool("/usr/bin/apt-get", |c| prepare(c.args(["-o", "DPkg::Lock::Timeout=600"])))
}

/// Runs a system tool that must not ask questions. Its words are only shown when something went wrong.
fn tool(program: &str, prepare: impl FnOnce(&mut Command) -> &mut Command) -> Result<(), String> {
    let mut command = Command::new(program);
    command.env("DEBIAN_FRONTEND", "noninteractive").env("LC_ALL", "C.UTF-8").stdin(std::process::Stdio::null());
    let output = prepare(&mut command).output().map_err(|e| format!("{program}: {e}"))?;
    if output.status.success() {
        return Ok(());
    }
    let said = [output.stdout, output.stderr].map(|text| String::from_utf8_lossy(&text).trim().to_string()).join("\n");
    let lines: Vec<&str> = said.lines().collect();
    Err(format!("{program} said:\n{}", lines[lines.len().saturating_sub(12)..].join("\n")))
}

fn launcher(option: &str, extra: &str) -> String {
    format!(
        "[Desktop Entry]\nType=Application\nName=Haltward\nComment=See what is guarding this computer\n\
         Exec=/usr/lib/haltward/haltward-window{option}\nTryExec=/usr/lib/haltward/haltward-window\n\
         Icon=org.haltward.window\nTerminal=false\nCategories=System;Security;\nStartupWMClass=haltward-window\n{extra}"
    )
}

const ICON: &[u8] = include_bytes!("../assets/haltward.png");

/// The limits leave out what would break it: threat rules are compiled while it runs, and it moves files anywhere.
///
/// Never order this after `systemd-resolved`. Stopping has to reload that service, and systemd would hold the reload
/// back until this one has stopped, so both would wait and no website would open meanwhile.
const GUARD: &str = "[Unit]
Description=Haltward guard
Documentation=https://github.com/badd-rabbit/haltward
Wants=haltward-watchdog.service
After=haltward-watchdog.service
StartLimitIntervalSec=0

[Service]
ExecStart=/usr/lib/haltward/haltwardd
ExecStopPost=-/usr/lib/haltward/haltwardd restore-dns
Restart=always
RestartSec=1
TimeoutStopSec=15
StateDirectory=haltward
StateDirectoryMode=0700
RuntimeDirectory=haltward
NoNewPrivileges=yes
RestrictNamespaces=yes
RestrictRealtime=yes
LockPersonality=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK

[Install]
WantedBy=multi-user.target
";

const WATCHDOG: &str = "[Unit]
Description=Restores the internet settings if the Haltward guard fails
StartLimitIntervalSec=0

[Service]
ExecStart=/usr/lib/haltward/haltwardd watchdog
Restart=always
RestartSec=1
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
";

const NOTIFIER: &str = "[Unit]
Description=Haltward notifications
StartLimitIntervalSec=0

[Service]
ExecStart=/usr/lib/haltward/haltward notifier
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
";

/// What the password window says.
const POLICY: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN" "http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">
<policyconfig>
  <vendor>Haltward</vendor>
  <action id="org.haltward.change">
    <description>Change what Haltward protects</description>
    <message>Haltward needs your password to change what protects this computer.</message>
    <icon_name>org.haltward.window</icon_name>
    <defaults>
      <allow_any>auth_admin</allow_any>
      <allow_inactive>auth_admin</allow_inactive>
      <allow_active>auth_admin</allow_active>
    </defaults>
    <annotate key="org.freedesktop.policykit.exec.path">/usr/lib/haltward/haltward</annotate>
  </action>
</policyconfig>
"#;

const COPYRIGHT: &str = "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Source: https://github.com/badd-rabbit/haltward

Files: *
Copyright: The Haltward contributors
License: Apache-2.0
 On Debian systems, the full text is in /usr/share/common-licenses/Apache-2.0.
";

/// The watchdog first, so the internet settings are never changed without it.
const AFTER_INSTALL: &str = r#"#!/bin/sh
set -e
if [ "$1" = configure ]; then
  systemctl --global enable haltward-notifier.service >/dev/null 2>&1 || true
  if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    systemctl enable haltward-watchdog.service haltward.service >/dev/null 2>&1
    systemctl restart haltward-watchdog.service haltward.service
    # Notifications for everyone who is signed in now. Others get them when they sign in.
    for folder in /run/user/[0-9]*; do
      person=${folder##*/}
      if [ "$person" -ge 1000 ] 2>/dev/null && [ -S "$folder/bus" ]; then
        timeout 10 systemctl --user --machine="$person@.host" daemon-reload >/dev/null 2>&1 || true
        timeout 10 systemctl --user --machine="$person@.host" restart haltward-notifier.service >/dev/null 2>&1 || true
      fi
    done
  fi
fi
"#;

/// Stops here if the internet settings cannot be restored, because removing Haltward would cut the connection.
const BEFORE_REMOVE: &str = r#"#!/bin/sh
set -e
if [ "$1" = remove ] || [ "$1" = deconfigure ]; then
  if [ -d /run/systemd/system ]; then
    systemctl stop haltward.service || true
    if ! /usr/lib/haltward/haltwardd restore-dns; then
      echo "Haltward was not removed, because your DNS settings are not back yet." >&2
      systemctl start haltward.service || true
      exit 1
    fi
    systemctl stop haltward-watchdog.service || true
    for folder in /run/user/[0-9]*; do
      person=${folder##*/}
      if [ "$person" -ge 1000 ] 2>/dev/null && [ -S "$folder/bus" ]; then
        timeout 10 systemctl --user --machine="$person@.host" stop haltward-notifier.service >/dev/null 2>&1 || true
      fi
    done
    systemctl disable haltward.service haltward-watchdog.service >/dev/null 2>&1 || true
  fi
  systemctl --global disable haltward-notifier.service >/dev/null 2>&1 || true
fi
"#;

/// Quarantined files stay unless someone purges the package. An empty quarantine is not worth a folder.
const AFTER_REMOVE: &str = r#"#!/bin/sh
set -e
data=/var/lib/haltward
if [ "$1" = purge ]; then
  rm -rf "$data"
elif [ "$1" = remove ] && [ -d "$data" ]; then
  find "$data" -mindepth 1 -maxdepth 1 ! -name quarantine -exec rm -rf {} +
  rmdir "$data/quarantine" "$data" 2>/dev/null || true
fi
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
fi
"#;
