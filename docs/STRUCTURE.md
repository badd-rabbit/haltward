# Structure

**Purpose:** which folder owns what. **Status:** matches the code on 2026-12-28. **Related:** [architecture](ARCHITECTURE.md)

| Path | Owns | State |
|---|---|---|
| `crates/haltward-engine` | Verdicts. `command.rs` rules, `shell.rs` command splitting, `file.rs` scanning, `lists.rs` hashes and domains, `redact.rs` secrets | Exists |
| `crates/haltward-platform` | Everything that differs between systems. `process.rs` finds new programs, `stop.rs` ends them, `dns.rs` reads and changes macOS DNS settings | Exists |
| `crates/haltward-cli` | The `haltward` command. `service.rs` talks to the service, `install.rs` adds and removes it | Exists |
| `rules/yara` | Built-in file rules | Exists |
| `scripts/check_docs.py` | Keeps these pages consistent | Exists |
| `spikes` | Throwaway risk checks, never shipped | Exists |
| `crates/haltwardd` | Background service. `service.rs` decides and acts, `files.rs` watches folders, `helper.rs` runs in each person's account, `helpers.rs` is the service's side of it, `handover.rs` passes open files between them, `links.rs` runs the DNS guard, `threats.rs` loads the threat list, `quarantine.rs`, `history.rs`, `server.rs`, `messages.rs` | Exists, macOS |
| `crates/haltward-ipc` | Messages between the service and everything else | Exists |
| `crates/haltward-dns` | Local resolver, and taking over and restoring DNS settings | Exists |
| `crates/haltward-pack` | Threat list format and signature. Its program builds the list | Exists |
| `rules/threat-pack.pub`, `threat-pack.url` | Public key and home of the threat list | Exists |
| `app` | Tauri window | Phase 5 |
| `shell` | Shell add-ons | Phase 6 |
| `scripts/haltward.sh`, `haltward.ps1` | Download scripts | Phase 8 |

The engine never kills, moves or changes anything. That keeps it easy to test and safe to reuse.
