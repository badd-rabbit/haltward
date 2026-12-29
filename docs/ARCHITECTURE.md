# Architecture

**Purpose:** how the parts work together. **Status:** everything here is built. **Related:** [structure](STRUCTURE.md), [threat model](THREAT-MODEL.md), [why Rust and Tauri](decisions/0001-rust-and-tauri.md)

```
 window + tray (normal user)      haltward CLI      shell add-on
          \                            |                /
           ---- local socket / named pipe, caller checked ----
                                 |
                haltwardd: background service (admin/root)
      files | processes | DNS | quarantine | history
                                 |
          haltward-engine: YARA-X, hashes, domains, command rules
```

## Verdicts

| Verdict | Meaning | Service response |
|---|---|---|
| `Clear` | Nothing found | None |
| `Unsure` | Could be fine | Notify |
| `Dangerous` | Exact match or complete attack pattern | Act, then notify |

## Rules for the service

- Before stopping a program, check its number and start time again. Stop its children too. Never touch the protected system list.
- Turning protection off, uninstalling, restoring a file and allowing a website need the system's admin prompt.
- Hold to confirm prevents accidents. It is not a security control.
- The service knows who is asking from the socket itself, never from the message. People see only their own events and files.
- The window never runs as admin and judges nothing. For a choice that weakens protection it asks the system for the password or permission and runs the installed `haltward` command with it. Every word is passed as an argument, so none can become a command.
- The service replaces itself only with a newer version that was signed with the release key. See [updates](features/service.md).
- A guard that does not answer is shown as not running, never as fine.
- The terminal app runs as admin only for `--install`, `--uninstall`, `quarantine restore`, `guard` and `links`.
- Installed programs are written as new files, never cloned, so they belong to the administrator. A service that runs as root must not be a file its user can change.
- The watchdog is a second process, because a crashed service cannot clean up after itself.
- A root service cannot show notifications, so a small helper runs in each person's session and listens to the service.
- On macOS the same helper opens new files in Downloads and Desktop and passes them, already open, to the service. It judges nothing. The service trusts nothing it says, takes the owner from the socket, and fingerprints its own copy before the helper deletes the original. See [why](decisions/0003-private-folders-on-macos.md). On Windows and Linux the service has full access and needs no such helper.
