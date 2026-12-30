# Structure

**Purpose:** which folder owns what. **Status:** matches the code on 2026-12-30. **Related:** [architecture](ARCHITECTURE.md)

| Path | Owns | State |
|---|---|---|
| `crates/haltward-engine` | Verdicts. `command.rs` rules, `shell.rs` command splitting, `file.rs` scanning, `lists.rs` hashes and domains, `redact.rs` secrets, `verdict.rs` how sure Haltward is | Exists |
| `crates/haltward-platform` | Everything that differs between systems. `process.rs` finds new programs, `stop.rs` ends them, `dns_macos.rs`, `dns_linux.rs` and `dns_windows.rs` read and change DNS settings. On Windows `starts.rs` hears of new programs from the system, `stop_windows.rs` ends programs, `people.rs` knows whose they are, and `places.rs` knows where Windows keeps things | Exists |
| `crates/haltward-cli` | The `haltward` command. `preview.rs` is `--try`, `messages.rs` every sentence people read, `safe.rs` cleans text from outside. `service.rs` talks to the service, `install.rs` adds and removes it, with `install_macos.rs` for the apps, `install_linux.rs` for the package and `install_windows.rs` for the services, `notifier.rs` and `toast.rs` show notifications on Windows, `shell.rs` turns the shell add-on on and off | Exists |
| `rules/yara` | Built-in file rules | Exists |
| `scripts/check_docs.py` | Keeps these pages true to the code: links, file names, this table, the map in AGENTS and version numbers | Exists |
| `scripts/retry.sh` | Starts a GitHub run again if it only lacked a computer | Exists |
| `spikes` | Throwaway risk checks, never shipped | Exists |
| `crates/haltwardd` | Background service. `service.rs` decides and acts, `files.rs` watches folders, `helper.rs` runs in each person's account, `helpers.rs` is the service's side of it, `handover.rs` passes open files between them, `links.rs` runs the DNS guard, `threats.rs` loads the threat list, `updates.rs` finds and starts new versions, `quarantine.rs`, `seen.rs` remembers files that passed, `history.rs`, `server.rs`, `messages.rs`. `door_unix.rs` and `door_windows.rs` let others talk to it and know who they are. `system_macos.rs`, `system_linux.rs` and `system_windows.rs` know the folders and who is at the screen. `quarantine_unix.rs` and `quarantine_windows.rs` move the files. The helper parts are macOS only, and `helpers_none.rs` stands in for them elsewhere. `bin_windows.rs` is how Windows starts it | Exists |
| `crates/haltward-ipc` | Messages between the service and everything else. `client.rs` sends them | Exists |
| `crates/haltward-dns` | `resolver.rs` answers lookups, `takeover.rs` takes over and restores DNS settings, `message.rs` reads and writes DNS messages | Exists |
| `crates/haltward-pack` | Format and signature of the threat list and of releases (`release.rs`). `filter.rs` decides what may go into the list. Its program makes both | Exists |
| `rules/threat-pack.pub`, `threat-pack.url` | Public key and home of the threat list | Exists |
| `app/src` | The window: `ui` has the design system, `screens` the pages, `bridge.ts` everything it can ask for, `demo-bridge.ts` pretend data | Exists |
| `app/src-tauri` | Go-between with its own Cargo workspace: `ask.rs` guard messages, `admin.rs` password question, `scan.rs`, `terminal.rs` shell add-on, `tray.rs`, `choices.rs` | Exists |
| `scripts/make-icons.swift` | Draws the app and menu bar icons | Exists |
| `shell` | Shell add-ons for zsh, bash, fish and PowerShell. They are built into `haltward` and copied out when installing | Exists |
| `site` | The download page, with `haltward.sh` and `haltward.ps1`, which download, check and run Haltward | Exists |
| `scripts/release` | `macos.sh`, `windows.sh` and `linux.sh` make the files, `try.sh` installs, updates and removes them for real on GitHub, `sign.sh` signs them, `common.sh` is shared by them | Exists |
| `.github/workflows` | `ci.yml` checks every change, `threat-pack.yml` rebuilds the threat list, `release.yml` publishes a version, `pages.yml` publishes the page, `retry.yml` starts jobs again that never got a computer. `.github/actions/window` holds the steps for the window. See [GitHub checks](GITHUB-CHECKS.md) | Exists |
| `rules/release.pub`, `release.url`, `macos.crt` | Public halves of the signing keys, and where new versions are | Exists |

The engine never kills, moves or changes anything. That keeps it easy to test and safe to reuse.
