# Status

**Purpose:** the truth about what works. **Updated:** 2026-12-29. **Related:** [requirements](REQUIREMENTS.md), [plan](superpowers/plans/2026-12-27-phases-0-to-2.md)

**Planned**: not started. **Building**: partly works. **Done**: finished and tested on the systems listed.

| Feature | State | Tested by running it on |
|---|---|---|
| [Command checks](features/commands.md) | Done. The background service stops dangerous ones | macOS, Linux |
| [File scanning](features/files.md) | Done on macOS. Scans by hand use the threat list too once Haltward is installed | macOS, Linux |
| [Process watcher](features/processes.md) | Done | macOS, Linux, Windows |
| [Terminal app](features/cli.md) | Done | macOS, Linux, Windows |
| [Background service](features/service.md) | Building: starts as root and watches commands. Stopping and quarantine are tested only without admin rights | macOS, Linux |
| [Install and uninstall on Windows](features/service.md) | Installing is done. On 2026-12-30 the owner installed it from a normal PowerShell window on one Windows 11 laptop: both services run, and Haltward is listed in Settings > Apps. Removing was only tried as administrator, by a test on 2026-12-29, and nothing stayed behind except a temporary file. Removing it from Settings > Apps and restarting the laptop are untried | Windows |
| [Install and uninstall](features/service.md) | Done, from the terminal and with the "Uninstall Haltward" app. On Linux it was installed on one Ubuntu 26.04 computer on 2026-12-28. Removing it on 2026-12-29 gave the internet settings back but took three minutes, because two services waited for each other. That is fixed, and the fix is untried on an installed copy | macOS, Linux |
| [Downloads and Desktop on macOS](decisions/0003-private-folders-on-macos.md) | Done. On one Mac, the owner clicked Allow twice and an installed Haltward caught a test file in each folder in about a second. Restoring was only tested without admin rights | macOS |
| Notifications | Done. The owner saw them appear for test files on 2026-12-28. Nobody has seen one on Windows yet | macOS |
| [DNS guard](features/dns.md) | Done. On one Mac it took over the real settings, blocked the practice website, and uninstalling put them back. A crash was only tested with pretend settings. On one Ubuntu computer it took over the real settings, and apps in Docker could still look up websites. After a real force-kill there, the old settings were back in under 0.1 seconds, and the guard was on again within 1.5 seconds. On Windows a crash was only tested with pretend settings, and the watchdog restored them after 2.5 seconds. The installed guard there blocked the practice website while other websites kept working | macOS, Linux, Windows |
| [Threat list](THREAT-DATA.md) | Done. The first public list was built on GitHub on 2026-12-27 and opens with the built-in key | macOS |
| [Quarantine](features/quarantine.md) | Done, without admin rights. On Linux it also locked away a test file as root. Restoring as root is untried. On Windows holding, restoring and deleting were tested as administrator with a harmless file | macOS, Linux, Windows |
| [Shell add-on](features/shell-addon.md) | Done for zsh, bash and fish, in real terminals with pretend profiles. Untried on the installed copy. Windows PowerShell 5.1 was tried by typing on one laptop, without changing a profile. PowerShell 7 is untried | macOS, Linux by automatic tests, Windows |
| [Window and tray](features/interface.md) | Building: the owner opened it with a test guard on 2026-12-28. The password question and the menu bar menu are untried on an installed copy. On Linux it opened on an invisible screen and showed the test guard. On Windows the owner opened the installed window on 2026-12-30 and found the icon, which Windows 11 hides until it is turned on in the taskbar settings. The icon's menu is untried there | macOS, Windows |

The automatic tests pass on Windows, Linux and macOS on GitHub (first run 2026-12-27). The Windows guard is newer than the last upload, so only the laptop has run its tests. On a computer where Haltward is installed, a few tests with pretend attacks fail, because the installed guard stops them first.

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
| 7 Windows and Linux | Linux installed on one computer, including a real crash and removal. The fix for slow stopping is still to be tried there. Windows is installed on one laptop. A restart, a real crash and removal by the owner are still to be tried there. [Plan](superpowers/plans/2026-12-28-phase-7.md) |
| 8 Release | Planned |
