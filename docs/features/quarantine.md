# Quarantine

**Purpose:** hold dangerous files safely. **Status:** done. Locking files away was tried on installed copies on macOS and Linux. Restoring there is untried. **Related:** [status](../STATUS.md), [files](files.md), [service](service.md)

**Code and tests:** `crates/haltwardd/src/quarantine.rs`, `crates/haltwardd/src/quarantine_unix.rs`, `crates/haltwardd/src/quarantine_windows.rs`

- A file is moved to an admin-only folder, loses its permission to run, and its old path, owner and fingerprint are recorded.
- The service runs as root in folders other people control. So it refuses links at every step, checks the fingerprint again, and confirms after the move that it holds the same file. A changed file is left alone and checked again.
- **Restore** puts the file back unchanged and never replaces another file. It needs an admin password, because the same file is then trusted in that place. A changed or copied version is not trusted.
- On macOS, files in Downloads and Desktop are copied into quarantine from the open file the helper hands over, checked again, and only then deleted. Restoring goes through the helper too, so the owner must be signed in. The restored file is marked as downloaded, so macOS still asks before opening it.
- On Windows the file is copied in a disguised form, so nobody can run it by accident and other antivirus programs leave it alone. The original is deleted through the same open file that was checked. A restored file is marked as downloaded, so Windows still warns before opening it.
- **Delete** is for the file's owner or an admin.
- Uninstalling asks what to do with quarantined files, and keeps them when nobody can answer.

**Limits:** a program that already has the file open can keep reading it. If the file has a second name (hard link), only the found name is moved, though the file also loses its permission to run under the other.
