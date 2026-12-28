# Status

**Purpose:** the truth about what works. **Updated:** 2026-12-28. **Related:** [requirements](REQUIREMENTS.md), [plan](superpowers/plans/2026-12-27-phases-0-to-2.md)

**Planned**: not started. **Building**: partly works. **Done**: finished and tested on the systems listed.

| Feature | State | Tested by running it on |
|---|---|---|
| [Command checks](features/commands.md) | Done. The background service stops dangerous ones | macOS |
| [File scanning](features/files.md) | Done on macOS. Scans by hand use the threat list too once Haltward is installed | macOS |
| [Process watcher](features/processes.md) | Done for macOS | macOS |
| [Terminal app](features/cli.md) | Done for macOS | macOS |
| [Background service](features/service.md) | Building: starts as root and watches commands. Stopping and quarantine are tested only without admin rights | macOS |
| [Install and uninstall](features/service.md) | Done, from the terminal and with the "Uninstall Haltward" app | macOS |
| [Downloads and Desktop on macOS](decisions/0003-private-folders-on-macos.md) | Done. On one Mac, the owner clicked Allow twice and an installed Haltward caught a test file in each folder in about a second. Restoring was only tested without admin rights | macOS |
| Notifications | Done. The owner saw them appear for test files on 2026-12-28 | macOS |
| [DNS guard](features/dns.md) | Done. On one Mac it took over the real settings, blocked the practice website, and uninstalling put them back. A crash was only tested with pretend settings | macOS |
| [Threat list](THREAT-DATA.md) | Done. The first public list was built on GitHub on 2026-12-27 and opens with the built-in key | macOS |
| [Quarantine](features/quarantine.md) | Done, without admin rights. Untried as root | macOS |
| [Shell add-on](features/shell-addon.md) | Done for zsh, bash and fish, in real terminals with pretend profiles. Untried on the installed copy. PowerShell comes in phase 7 | macOS |
| [Window and tray](features/interface.md) | Building: the owner opened it with a test guard on 2026-12-28. The password question and the menu bar menu are untried on an installed copy | macOS |

The automatic tests pass on Windows, Linux and macOS on GitHub (first run 2026-12-27). They cover the parts that exist there: scanning, command checks and the preview. Nobody has tried Haltward by hand on Windows or Linux.

## Phases

| Phase | State |
|---|---|
| 0 Foundation | Done |
| 1 Risk checks | Done on macOS. [PowerShell waits for phase 7](decisions/0002-risk-checks.md) |
| 2 Engine and terminal app | Done |
| 3 Background service on macOS | Done on one Mac |
| 4 DNS guard and threat data | Done |
| 5 Interface | Built, waiting for a try after installing |
| 6 Shell add-on | Built, waiting for a try after installing |
| 7 Windows and Linux | Next |
| 8 Release | Planned |
