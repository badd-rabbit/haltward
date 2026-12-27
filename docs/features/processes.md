# Process watcher

**Purpose:** notice programs as they start. **Status:** done on macOS. **Related:** [status](../STATUS.md), [commands](commands.md), [risk checks](../decisions/0002-risk-checks.md)

**Code and tests:** `crates/haltward-platform/src/process.rs`, `crates/haltward-platform/src/stop.rs`

The first look covers programs that were already running, so nothing hides by starting before Haltward. After that it lists program numbers every 25 ms and reads details only for new ones. A new program first shows its parent's arguments, so each one is rechecked for a second.

**Limits:** see the [threat model](../THREAT-MODEL.md). A normal user sees only their own programs' arguments.

**Pipes:** `curl … | sh` typed in a terminal becomes two programs. When a downloader or a bare shell starts, programs with the same group and parent that started within 5 seconds are judged together.

**Stopping:** the number and start time must both match. The program is frozen first, then its children are found and frozen, then all are ended. Haltward, whatever started it, and programs under `/System`, `/usr/libexec`, `/usr/sbin` and `/sbin` are never stopped.
