# Platforms

**Purpose:** what differs between systems. **Status:** macOS tested, others planned. **Related:** [status](STATUS.md), [risk checks](decisions/0002-risk-checks.md)

| Part | macOS | Windows | Linux |
|---|---|---|---|
| New programs | List numbers every 25 ms, read details of new ones | ETW kernel-process events | netlink process events |
| New files | FSEvents | ReadDirectoryChanges | inotify |
| Downloads and Desktop | [A helper in each account](decisions/0003-private-folders-on-macos.md), after the person clicks Allow | The service, with full access | The service, with full access |
| DNS | Loopback resolver, `networksetup` | Loopback resolver | systemd-resolved or NetworkManager |
| Service | launchd | Windows Service | systemd |
| Uninstall | "Uninstall Haltward" app | Settings > Apps | Package manager |

- **macOS:** true blocking needs an entitlement that only Apple grants. The system bash is version 3.2, which needs a different shell add-on from modern bash.
- **Cloud files:** files not yet downloaded are skipped and reported, so scanning never triggers a download.
- **Android and iPhone (later):** no app can watch other apps' programs or commands. Links and limited file checks are possible.
