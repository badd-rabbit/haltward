# File scanning

**Purpose:** find malicious files. **Status:** scans on request, and in the background through the [service](service.md). **Related:** [status](../STATUS.md), [threat data](../THREAT-DATA.md), [quarantine](quarantine.md)

**Code:** `crates/haltward-engine/src/file.rs`, `rules/yara/core.yar`. **Tests:** `crates/haltward-engine/tests/files.rs`

Each file is compared with known fingerprints (SHA-256) and YARA rules. A rule leads to `Dangerous` only when its metadata says `confidence = "high"`.

- Links are not followed. Pipes, devices and undownloaded cloud files are skipped.
- Files over 64 MB are read in pieces. Each check stops after 30 seconds.
- Anything skipped or unreadable is reported as not checked. A scan that could read nothing says so, and never that no threats were found. If the privacy settings of macOS are the reason, it explains how to allow access.

On macOS, new files in Downloads and Desktop reach the service through a [helper](../decisions/0003-private-folders-on-macos.md). On Windows and Linux the service will read them itself.

**Limits:** `haltward scan` uses the threat list only where Haltward is installed. Archives are not opened. Matches with rules from the list only notify.
