# Status

**Purpose:** the truth about what works. **Updated:** 2026-12-27. **Related:** [requirements](REQUIREMENTS.md), [plan](superpowers/plans/2026-12-27-phases-0-to-2.md)

**Planned**: not started. **Building**: partly works. **Done**: finished and tested on the systems listed.

| Feature | State | Tested by running it on |
|---|---|---|
| [Command checks](features/commands.md) | Done. The background service stops dangerous ones | macOS |
| [File scanning](features/files.md) | Done on macOS. Scans by hand use only the built-in checks, the service also uses the threat list | macOS |
| [Process watcher](features/processes.md) | Done for macOS | macOS |
| [Terminal app](features/cli.md) | Done for macOS | macOS |
| [Background service](features/service.md) | Building: starts as root and watches commands. Stopping and quarantine are tested only without admin rights | macOS |
| [Install and uninstall](features/service.md) | Done from the terminal. The "Uninstall Haltward" app is untried | macOS |
| Notifications | Building: words reach the system tool safely. No real notification has been seen | |
| [DNS guard](features/dns.md) | Done. On one Mac it took over the real settings, blocked the practice website, and uninstalling put them back. A crash was only tested with pretend settings | macOS |
| [Threat list](THREAT-DATA.md) | Done. The first public list was built on GitHub on 2026-12-27 and opens with the built-in key | macOS |
| [Quarantine](features/quarantine.md) | Done, without admin rights. Untried as root | macOS |
| [Shell add-on](features/shell-addon.md) | Planned. Technique proven in zsh, bash and fish | |
| [Window and tray](features/interface.md) | Planned | |

The automatic tests pass on Windows, Linux and macOS on GitHub (first run 2026-12-27). They cover the parts that exist there: scanning, command checks and the preview. Nobody has tried Haltward by hand on Windows or Linux.

## Phases

| Phase | State |
|---|---|
| 0 Foundation | Done |
| 1 Risk checks | Done on macOS. [PowerShell waits for phase 7](decisions/0002-risk-checks.md) |
| 2 Engine and terminal app | Done |
| 3 Background service on macOS | Built and installed once. Folder access, notifications and the uninstaller app remain to be seen working |
| 4 DNS guard and threat data | Done |
| 5 Interface | Next |
| 6 Shell add-on | Planned |
| 7 Windows and Linux | Planned |
| 8 Release | Planned |
