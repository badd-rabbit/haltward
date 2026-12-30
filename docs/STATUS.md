# Status

**Purpose:** the truth about what works. **Updated:** 2026-12-30. **Related:** [requirements](REQUIREMENTS.md), [plan](superpowers/plans/2026-12-27-phases-0-to-2.md)

**Planned**: not started. **Building**: partly works. **Done**: finished and tested on the systems listed.

| Feature | State | Tested by running it on |
|---|---|---|
| [Command checks](features/commands.md) | Done. The background service stops dangerous ones | macOS, Linux |
| [File scanning](features/files.md) | Done on macOS. Scans by hand use the threat list too once Haltward is installed | macOS, Linux |
| [Process watcher](features/processes.md) | Done | macOS, Linux, Windows |
| [Terminal app](features/cli.md) | Done | macOS, Linux, Windows |
| [Background service](features/service.md) | Done on macOS and Linux. Installed copies ended a pretend attack on one Ubuntu computer, and locked test files away there and on one Mac. On Windows it runs on one laptop, where a restart and a real crash are untried | macOS, Linux, Windows |
| [Install and uninstall on Windows](features/service.md) | Installing is done. On 2026-12-30 the owner installed it from a normal PowerShell window on one Windows 11 laptop: both services run, and Haltward is listed in Settings > Apps. Removing was only tried as administrator, by a test on 2026-12-29, and nothing stayed behind except a temporary file. Removing it from Settings > Apps and restarting the laptop are untried | Windows |
| [Install and uninstall](features/service.md) | Done, from the terminal and with the "Uninstall Haltward" app. On Linux it was installed on one Ubuntu 26.04 computer on 2026-12-28. Removing it on 2026-12-29 gave the internet settings back but took three minutes, because two services waited for each other. That is fixed: on 2026-12-30 removing it took 6 seconds on GitHub's Ubuntu 22.04 | macOS, Linux |
| [Downloads and Desktop on macOS](decisions/0003-private-folders-on-macos.md) | Done. On one Mac, the owner clicked Allow twice and an installed Haltward caught a test file in each folder in about a second. Restoring was only tested without admin rights | macOS |
| Notifications | Done. The owner saw them appear for test files on 2026-12-28. Nobody has seen one on Windows yet | macOS |
| [DNS guard](features/dns.md) | Done. On one Mac it took over the real settings, blocked the practice website, and uninstalling put them back. A crash was only tested with pretend settings. On one Ubuntu computer it took over the real settings, and apps in Docker could still look up websites. After a real force-kill there, the old settings were back in under 0.1 seconds, and the guard was on again within 1.5 seconds. On Windows a crash was only tested with pretend settings, and the watchdog restored them after 2.5 seconds. The installed guard there blocked the practice website while other websites kept working | macOS, Linux, Windows |
| [Threat list](THREAT-DATA.md) | Done. The first public list was built on GitHub on 2026-12-27 and opens with the built-in key | macOS |
| [Quarantine](features/quarantine.md) | Done, without admin rights. On Linux it also locked away a test file as root. Restoring as root is untried. On Windows holding, restoring and deleting were tested as administrator with a harmless file | macOS, Linux, Windows |
| [Shell add-on](features/shell-addon.md) | Done for zsh, bash and fish, in real terminals with pretend profiles. Untried on the installed copy. Windows PowerShell 5.1 was tried by typing on one laptop, without changing a profile. PowerShell 7 is untried | macOS, Linux by automatic tests, Windows |
| [What was found on this computer](features/service.md) | Built. Automatic tests only, and seen in the window with pretend data | macOS, Linux, Windows by automatic tests |
| [Updates](features/service.md) | Built. Finding, checking, unpacking and giving up are tested. `scripts/release/try.sh` does a real one on GitHub before each release. On 2026-12-30 it passed on macOS, Windows and Linux, and put the old version back after a broken one, on Linux also while `apt` was busy. Nobody has updated their own computer this way yet | macOS, Linux, Windows by automatic tests |
| [Downloads](RELEASING.md) | Built. Archives for the download scripts and updates, no installers to double-click. The Mac one was made on one Mac, for Apple silicon only, and laid out in a test folder with their signatures intact. On 2026-12-30 GitHub built, installed and removed all three, and published them as 0.1.0. The public files match their signatures, and the Mac apps are signed for both kinds of processor | macOS, Linux, Windows on GitHub |
| [Download page and scripts](RELEASING.md) | Done. Published on 2026-12-30. The public Mac script was run in preview mode on one Mac. Nobody has installed from the public scripts yet. The one for Windows ran a signed test copy before publishing, and the shared Mac and Linux one is untried on Linux. Both refused a changed copy and a forged list | macOS, Windows |
| [Window and tray](features/interface.md) | Building: the owner opened it with a test guard on 2026-12-28. The password question and the menu bar menu are untried on an installed copy. On Linux it opened on an invisible screen and showed the test guard. On Windows the owner opened the installed window on 2026-12-30 and found the icon, which Windows 11 hides until it is turned on in the taskbar settings. The icon's menu is untried there | macOS, Windows |

On 2026-12-30 all tests passed on the Mac, the Ubuntu computer and the Windows laptop, except those with pretend attacks, which fail where Haltward is installed because the real guard gets there first. On GitHub all tests pass on macOS, Linux and Windows, when it has a free Mac. See [GitHub checks](GITHUB-CHECKS.md).

## Phases

| Phase | State |
|---|---|
| 0 Foundation | Done |
| 1 Risk checks | [Done](decisions/0002-risk-checks.md) |
| 2 Engine and terminal app | Done |
| 3 Background service on macOS | Done on one Mac |
| 4 DNS guard and threat data | Done |
| 5 Interface | Built, waiting for a try after installing |
| 6 Shell add-on | Built, waiting for a try after installing |
| 7 Windows and Linux | Linux installed on one computer, including a real crash and removal. Windows is installed on one laptop. A restart, a real crash and removal by the owner are still to be tried there. [Plan](superpowers/plans/2026-12-28-phase-7.md) |
| 8 Release | Done. 0.1.0 is published. [Plan](superpowers/plans/2026-12-30-phase-8.md) |
