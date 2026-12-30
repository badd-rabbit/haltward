# Process watcher

**Purpose:** notice programs as they start. **Status:** done. **Related:** [status](../STATUS.md), [commands](commands.md), [risk checks](../decisions/0002-risk-checks.md)

**Code and tests:** `crates/haltward-platform/src/process.rs`, `crates/haltward-platform/src/starts.rs` (Windows), `crates/haltward-platform/src/stop.rs`, `crates/haltward-platform/src/stop_windows.rs`

The first look covers programs that were already running, so nothing hides by starting before Haltward. After that it looks for new program numbers and reads details only for those: on macOS by listing them every 25 ms, on Linux by following the [newest number](../decisions/0002-risk-checks.md) every 15 ms. On Windows the system [reports each new program](../decisions/0002-risk-checks.md) with its full command. A new program first shows its parent's arguments, so each one is rechecked for a second.

**Limits:** see the [threat model](../THREAT-MODEL.md). A normal user sees only their own programs' arguments.

**Pipes:** `curl … | sh` typed in a terminal becomes two programs. When a downloader or a bare shell starts, programs with the same group and parent that started within 5 seconds are judged together.

**Stopping on macOS and Linux:** the number and start time must both match. The program is frozen first, then its children are found and frozen, then all are ended. Haltward, whatever started it, and programs under `/System`, `/usr/libexec`, `/usr/sbin` and `/sbin` are never stopped. On Linux the system's own services and the desktop are protected, and the program must really be the file at that path.

**Stopping on Windows:** the number and start time must match here too. Nothing can be frozen without unsafe code, so the program is ended first and its children are looked for afterwards. Haltward, whatever started it, and the programs that keep a session alive, such as `explorer.exe` and `lsass.exe`, are never stopped. PowerShell, `cmd` and `mshta` can be, because attacks borrow them.
