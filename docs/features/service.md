# Background service

**Purpose:** guard the computer all the time. **Status:** built for macOS. Installed and removed from the terminal on one Mac on 2026-12-27. **Related:** [status](../STATUS.md), [architecture](../ARCHITECTURE.md), [processes](processes.md), [quarantine](quarantine.md)

**Code:** `crates/haltwardd`, `crates/haltward-cli/src/install.rs`, `crates/haltward-cli/src/service.rs`. **Tests:** `crates/haltwardd/tests/service.rs`, `crates/haltward-cli/tests/cli.rs`

## What it does

- Judges each program as it starts. Stops dangerous ones with their children.
- Checks new files in Downloads, Desktop, `/private/tmp`, `/Users/Shared` and startup folders once they have been quiet for half a second. Files already there are checked when the service starts. On macOS a helper in each account opens the ones in Downloads and Desktop, see [why](../decisions/0003-private-folders-on-macos.md).
- New files go first. Files that were already there wait their turn: after each short burst the service rests nine times as long, so a full Desktop is checked over minutes or hours instead of slowing the computer. Files that passed are remembered in `data/seen`, which only the administrator can read or change. They are read again only when the file or the detection rules change. A list with only new fingerprints is compared with the remembered ones.
- Checks website names, see the [DNS guard](dns.md).
- Loads the [threat list](../THREAT-DATA.md) and looks for a newer one every day.
- Mentions the same uncertain thing at most once in 10 minutes.
- Keeps a history with secrets removed. It rolls over at 5 MB and keeps one older file.
- Each guard can be turned off with the administrator password. Files that arrive meanwhile are checked when it is turned on again.
- If a guard fails, the service ends and launchd starts a fresh one.

Measured on one Mac with a release build, the full threat list and an almost empty folder: 0.9% of one core when idle, 57 MB of memory, a dangerous command stopped in about 37 ms, and about 0.3 ms added to each website lookup. The list takes about 2 seconds to load, and file checks start after that. Commands are watched from the start.

## What installing adds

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

## Limits

- Downloads and Desktop are checked only while their owner is signed in and has clicked Allow. `haltward status` says when that is missing and what to do.
- After Don't Allow, the helper starts again every minute, because macOS tells only a fresh program that the answer has changed.
- Builds are signed without an identity, so macOS may ask again after an update. See [risk checks](../decisions/0002-risk-checks.md).
- The first check of a full Desktop, and one after the detection rules change, still reads every file. On one Mac with 245,000 files there, the version before `data/seen` used 10 to 30% of a core for over 25 minutes, after every restart. Now the first check takes about an hour at 8% of a core, with up to 200 MB of memory in the readings. After a restart the guard and its helper are quiet within 14 minutes, and the guard does 15 seconds of work instead of 280. At rest the guard then uses 0.5% of a core.
- `data/seen` is saved every five minutes and when the service stops. After a crash, the last few minutes are checked again.
- Notifications appear under the name Script Editor.
- Startup folders of people added after the service started are covered from the next restart.
