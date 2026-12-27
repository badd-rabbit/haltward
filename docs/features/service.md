# Background service

**Purpose:** guard the computer all the time. **Status:** built for macOS. Installed and removed from the terminal on one Mac on 2026-12-27. **Related:** [status](../STATUS.md), [architecture](../ARCHITECTURE.md), [processes](processes.md), [quarantine](quarantine.md)

**Code:** `crates/haltwardd`, `crates/haltward-cli/src/install.rs`, `crates/haltward-cli/src/service.rs`. **Tests:** `crates/haltwardd/tests/service.rs`, `crates/haltward-cli/tests/cli.rs`

## What it does

- Judges each program as it starts. Stops dangerous ones with their children.
- Checks new files in Downloads, Desktop, `/private/tmp`, `/Users/Shared` and startup folders once they have been quiet for half a second. Files already there are checked when the service starts.
- Checks website names, see the [DNS guard](dns.md).
- Loads the [threat list](../THREAT-DATA.md) and looks for a newer one every day.
- Mentions the same uncertain thing at most once in 10 minutes.
- Keeps a history with secrets removed. It rolls over at 5 MB and keeps one older file.
- If a guard fails, the service ends and launchd starts a fresh one.

Measured on one Mac with a release build, the full threat list and an almost empty folder: 0.9% of one core when idle, 57 MB of memory, a dangerous command stopped in about 37 ms, and about 0.3 ms added to each website lookup. The list takes about 2 seconds to load, and the built-in checks work meanwhile.

## What installing adds

| Path | Why |
|---|---|
| `/Library/Application Support/Haltward/Haltward Guard.app` | The programs. Only root can change this folder |
| `/Library/Application Support/Haltward/data` | Quarantine, history and restored files |
| `/Library/LaunchDaemons/org.haltward.guard.plist` | Starts the service |
| `/Library/LaunchDaemons/org.haltward.watchdog.plist` | Starts the watchdog that restores DNS settings |
| `/Library/LaunchAgents/org.haltward.notifier.plist` | Starts the notifier for each person |
| `/Applications/Uninstall Haltward.app` | Removes everything after asking for a password |
| `/usr/local/bin/haltward` | The terminal command, unless something else has that name |

## Limits

- macOS hides Downloads and Desktop until the owner turns on Full Disk Access for Haltward Guard. `haltward status` says so and gives the steps.
- Builds are signed without an identity, so macOS may ask for that access again after an update. See [risk checks](../decisions/0002-risk-checks.md).
- Notifications appear under the name Script Editor until the window exists.
- People added after the service started are covered from the next restart.
