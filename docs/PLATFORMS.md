# Platforms

**Purpose:** what differs between systems. **Status:** macOS and Linux used on real computers. Windows installed on one laptop. **Related:** [status](STATUS.md), [risk checks](decisions/0002-risk-checks.md)

| Part | macOS | Windows | Linux |
|---|---|---|---|
| New programs | List numbers every 25 ms, read details of new ones | Windows' own event feed of starting programs, read every 20 ms | Every 15 ms, read the newest number the system gave out, and look only at new ones. List everything every 2 seconds |
| New files | FSEvents | ReadDirectoryChanges | inotify |
| Downloads and Desktop | [A helper in each account](decisions/0003-private-folders-on-macos.md), after the person clicks Allow | The service, with full access | The service, with full access |
| DNS | Loopback resolver, `networksetup` | Loopback resolver, one rule in the name resolution policy | Loopback resolver, a `systemd-resolved` setting in `/run` |
| Service | launchd | Two Windows services: guard and watchdog. Notifications start at sign-in | systemd: guard, watchdog, and notifications in each account |
| Update | The new installer runs as its own process group | A hidden process that outlives the service | A separate systemd unit |
| Uninstall | "Uninstall Haltward" app | Settings > Apps, or `haltward --uninstall` | Package manager, `haltward --uninstall`, or Settings in the window |

- **macOS:** true blocking needs an entitlement that only Apple grants. The system bash is version 3.2, which needs a different shell add-on from modern bash.
- **Linux:** installing needs apt and systemd, so Ubuntu, Debian and systems made from them. Website checking also needs `systemd-resolved`, and is paused without it, with DNS over TLS, or with a VPN. The setting is in `/run`, so restarting the computer always removes it.
- **Windows:** everything is in `C:\Program Files\Haltward`, which only administrators can change. The DNS rule is kept in memory only, so restarting the computer always removes it. If an organisation sets rules of its own, Windows ignores ours and website checking is paused.
- **Cloud files:** files not yet downloaded are skipped and reported, so scanning never triggers a download.
- **Android and iPhone (later):** no app can watch other apps' programs or commands. Links and limited file checks are possible.
