# Background service

**Purpose:** guard the computer all the time. **Status:** used on one Mac and one Ubuntu computer. On Windows it is installed on one laptop, and has hardly been used there. **Related:** [status](../STATUS.md), [architecture](../ARCHITECTURE.md), [processes](processes.md), [quarantine](quarantine.md)

**Code:** `crates/haltwardd`, `crates/haltward-cli/src/install.rs` with `install_macos.rs`, `install_linux.rs` and `install_windows.rs`, `crates/haltward-cli/src/service.rs`. **Tests:** `crates/haltwardd/tests/service.rs`, `crates/haltwardd/tests/service_windows.rs`, `crates/haltward-cli/tests/cli.rs`

## What it does

The folders below are those of macOS. Linux and Windows have their own lists further down.

- Judges each program as it starts. Stops dangerous ones with their children.
- Checks new files in Downloads, Desktop, `/private/tmp`, `/Users/Shared` and startup folders once they have been quiet for half a second. Files already there are checked when the service starts. On macOS a helper in each account opens the ones in Downloads and Desktop, see [why](../decisions/0003-private-folders-on-macos.md).
- New files go first. Files that were already there wait their turn: after each short burst the service rests nine times as long, so a full Desktop is checked over minutes or hours instead of slowing the computer. Files that passed are remembered in `data/seen`, which only the administrator can read or change. They are read again only when the file or the detection rules change. A list with only new fingerprints is compared with the remembered ones.
- Checks website names, see the [DNS guard](dns.md).
- Loads the [threat list](../THREAT-DATA.md) and looks for a newer one every day.
- Mentions the same uncertain thing at most once in 10 minutes.
- Keeps a history with secrets removed. It rolls over at 5 MB and keeps one older file.
- Each guard can be turned off with the administrator password. Files that arrive meanwhile are checked when it is turned on again.
- If a guard fails, the service ends and the system starts a fresh one.

Measured on one Mac with a release build, the full threat list and an almost empty folder: 0.9% of one core when idle, 57 MB of memory, a dangerous command stopped in about 37 ms, and about 0.3 ms added to each website lookup. The list takes about 2 seconds to load, and file checks start after that. Commands are watched from the start.

## What was found

`haltward status` and the window's Home page count dangerous commands stopped, dangerous websites blocked, dangerous files locked away, and things to check. The counts come from this computer's own history, not from the threat list, which is the same everywhere. People see their own numbers, administrators see all. A blocked website belongs to whoever is at the screen, or to root when nobody is. Counts go down when the history drops its older file. Each find also gives a notification.

## Updates

**Code:** `updates.rs`, `haltward-pack/src/release.rs`, and `update` in `haltward-cli/src/install.rs`.

- Ten minutes after it starts and then every day, the service downloads `release.signed`. It goes on only if the signature is right and the version is higher than its own. Then it downloads the archive for this system and checks size and SHA-256.
- Everything is unpacked in `data/updates`, which only an administrator can open.
- The new version's own `haltward --install --update new` runs outside the service. It copies the installed programs, replaces them and waits until the guard runs. If it does not, the copy puts itself back. Settings, history and quarantine stay either way.
- A version is tried three times. After that `haltward status` says it is paused. `haltward update` and the button under Settings try again. They need no password, because only a newer, signed version can be installed, and they work once a minute.
- Before the first release there is nothing to find, and it says so without calling it an error. A failed download is explained in plain words, and the exact reason goes to the service's own output.
- `haltward guard updates off` stops the daily look and needs the password.
- On Windows, open windows and notifications go on as the old version until the next sign-in.

## What installing adds on macOS

| Path | Why |
|---|---|
| `/Library/Application Support/Haltward/Haltward Guard.app` | The service. Only root can change this folder |
| `/Library/Application Support/Haltward/Haltward.app` | The `haltward` command, which is also the helper. macOS asks about this app by name |
| `/Library/Application Support/Haltward/data` | Quarantine, history and restored files |
| `/Library/LaunchDaemons/org.haltward.guard.plist` | Starts the service |
| `/Library/LaunchDaemons/org.haltward.watchdog.plist` | Starts the watchdog that restores DNS settings |
| `/Library/LaunchAgents/org.haltward.notifier.plist` | Starts the helper for each person. It shows notifications and checks Downloads and Desktop |
| `/Applications/Haltward.app` | The [window](interface.md), if it was built. An app of that name that is not ours is left alone |
| `/Library/LaunchAgents/org.haltward.window.plist` | Shows the menu bar icon at sign-in |
| `/Applications/Uninstall Haltward.app` | Removes everything after asking for a password |
| `/usr/local/bin/haltward` | The terminal command, unless something else has that name |

## On Linux

`haltward --install` builds a `.deb` from the programs next to it and gives it to `apt`. So the software app or `apt remove haltward` removes it like any other. If another install is running, such as the system's own updates, it waits up to ten minutes for its turn. Removing stops if the DNS settings cannot be restored. Quarantined files stay unless the package is purged.

The service reads each person's Downloads and Desktop itself, wherever they chose to keep them, and startup folders. It also watches `/tmp`, `/var/tmp`, `/dev/shm`, `/etc/systemd/system`, `/etc/xdg/autostart` and `/etc/cron.d`. The first line of `folders()` in `system_linux.rs` is the list.

| Path | Why |
|---|---|
| `/usr/lib/haltward` | The service, the command, the window, the threat list and the shell add-ons |
| `/usr/bin/haltward` | Link to the command |
| `/var/lib/haltward` | Quarantine, history and restored files. Only root can look inside |
| `/run/haltward/socket` | Where the command and the window talk to the service |
| `/usr/lib/systemd/system/haltward.service`, `haltward-watchdog.service` | Start the service and the watchdog |
| `/usr/lib/systemd/user/haltward-notifier.service` | Shows notifications in each account |
| `/etc/xdg/autostart/org.haltward.window.desktop` | Shows the icon at sign-in |
| `/usr/share/polkit-1/actions/org.haltward.policy` | The sentence in the password window |

Installed on one Ubuntu 26.04 computer on 2026-12-28, it ended a pretend attack in 36 ms and locked away the test file in about half a second, which is mostly the wait for a file to stop changing. While it read a Desktop with 139,000 files for the first time it used 6 to 14% of one core and about 185 MB. A test copy with nothing to read used 0.9% and 13 MB, without the threat list.

## On Windows

`haltward --install` asks for permission once. Then a hidden copy running as administrator does the work, and undoes it if the guard does not start. Settings > Apps lists Haltward like any other app. Uninstalling stops, with the guard still on, if the DNS settings cannot be restored.

The service reads each person's Downloads and Desktop itself, also when they were moved to OneDrive, and their temporary and startup folders. It also watches `C:\Windows\Temp`, the shared Downloads and Desktop, and the shared startup folder. `folders()` in `system_windows.rs` is the list.

| Place | Why |
|---|---|
| `C:\Program Files\Haltward` | The service, the command, the notifier, the window, the threat list and the PowerShell add-on. Only administrators can change it |
| `data` in that folder | Quarantine, history and restored files. Only administrators can look inside |
| Services `Haltward` and `HaltwardWatchdog` | Start with Windows, and again a second after a crash |
| `Run` in the registry, for the whole computer | Starts notifications and the taskbar icon at sign-in |
| `Path` for the whole computer | Makes `haltward` work in every terminal |
| Start menu | The window, if it was built |

Windows does not delete a program that is running. So the old command is moved to `C:\Windows\Temp` and deletes itself shortly after.

Measured on one laptop with an unoptimised build: Windows reports a program after about 20 ms, and a pretend attack with its children was gone after about 0.3 seconds. The installed, optimised build was measured 7 to 10 minutes after installing, on a laptop with 12 logical processors, while it was still reading files for the first time: 2 to 5% of one core over a minute, with bursts to 21%, and 40 to 160 MB of memory. The quietest five seconds used 1.2% of one core. It is not measured at rest yet. Checking a typed command took 35 to 38 ms, and 50 to 119 ms the first time.

## Limits

- Downloads and Desktop are checked only while their owner is signed in and has clicked Allow. `haltward status` says when that is missing and what to do.
- After Don't Allow, the helper starts again every minute, because macOS tells only a fresh program that the answer has changed.
- Copies built from source are signed without an identity, so macOS may ask again after installing over them. Released ones keep one identity. See [risk checks](../decisions/0002-risk-checks.md).
- The first check of a full Desktop, and one after the detection rules change, still reads every file. On one Mac with 245,000 files there, the version before `data/seen` used 10 to 30% of a core for over 25 minutes, after every restart. Now the first check takes about an hour at 8% of a core, with up to 200 MB of memory in the readings. After a restart the guard and its helper are quiet within 14 minutes, and the guard does 15 seconds of work instead of 280. At rest the guard then uses 0.5% of a core.
- `data/seen` is saved every five minutes and when the service stops. After a crash, the last few minutes are checked again.
- Notifications appear under the name Script Editor.
- Startup folders of people added after the service started are covered from the next restart.
