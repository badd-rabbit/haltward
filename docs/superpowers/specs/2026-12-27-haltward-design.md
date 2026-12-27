# Haltward: a local guard for files, links and terminal commands

## Context

You want a free, public, open-source app that runs quietly in the background and catches malicious files, links and terminal commands, with a Rust engine and a polished interface. A main threat today is "ClickFix": a fake page persuades someone to paste a command that steals their data.

The project folder is empty, so everything here is new. **Haltward** is my name for it (it halts threats and wards the machine). It is unused on GitHub, crates.io, npm and Homebrew; I have not done a trademark check.

**Success:** a non-technical person installs it once, forgets about it, and gets one clear sentence when something dangerous is stopped.

## What you decided

| Topic | Decision |
|---|---|
| Audience | Public, free, open source |
| Platforms | macOS, Windows, Linux first. Android and iPhone later |
| Links | Local DNS guard |
| High-confidence threat | Act first, then notify in plain words. Uncertain items only notify |
| Commands | Detect and kill, plus an optional shell add-on offered at setup |
| Build | Rust background service + Tauri window |
| Signing | Free and automatic. Mac users click "Open Anyway" once |
| Terminal use | `--try` is a safe preview; `--install` is a real install with an uninstaller |
| Look | Mist and cobalt, 60-30-10, squircles, seven named interactions, liquid-fill button |
| Docs | Linked Markdown blueprint any AI agent can follow |

**My calls, correct any of them:** the name; Apache-2.0 licence; React + TypeScript + Motion inside Tauri; no accounts, no telemetry, nothing about you leaves the machine; English first.

**Not in version 1:** mobile apps, kernel drivers, full web-address inspection, cloud scanning, replacing the system's own antivirus.

## Approaches considered

1. **Rust + Tauri (chosen):** best fit for the custom motion and a later mobile version. Cost: visuals need testing in each system's webview.
2. **Pure Rust interface:** one language, but every animation is hand-built.
3. **Native window per OS:** most native feel, three interfaces to maintain.

## How it works

```
 Haltward window + tray (normal user)      haltward CLI      shell add-on
              \                                |                 /
               ------ local socket / named pipe, caller checked ------
                                     |
                    haltwardd: background service (admin/root)
        file watcher | process watcher | DNS guard | quarantine | history
                                     |
             haltward-engine: YARA-X, hash list, domain list, command rules
```

| Guard | macOS | Windows | Linux |
|---|---|---|---|
| New files (Downloads, Desktop, temp, startup folders) | FSEvents | ReadDirectoryChanges | inotify |
| New processes | Process polling | ETW kernel-process events | netlink process events |
| DNS | Local resolver on loopback | same | same, via systemd-resolved or NetworkManager |
| Service | launchd | Windows Service | systemd |

Rules that matter:

- **Verdicts:** `Clear`, `Unsure`, `Dangerous`. Only `Dangerous` triggers action. It requires an exact known-malware hash, a rule promoted to high confidence, or a complete malicious command pattern (for example, download + decode + run). One weak hint never kills anything.
- **Killing:** recheck process ID *and* start time first, stop the child processes too, and never touch a protected list of system processes.
- **Quarantine:** move to an admin-only folder, remove execute permission, record the original path and hash. Restore needs hold-to-confirm.
- **DNS safety:** save the original settings before changing them. Restore them on stop, crash, uninstall and failed health check, so a Haltward fault never leaves someone offline. Bad domains are refused; the rest go to the user's existing resolver. Detect VPNs, captive portals and browser encrypted DNS, and warn instead of fighting them.
- **Threat data:** a scheduled GitHub job collects feeds, tests them against known-good files, and publishes a signed pack. Apps verify the signature, then compile YARA rules locally. No feed key ships in the app. Each source's licence is recorded, and a source is excluded if redistribution is not clearly allowed.
- **Weakening protection** (turning it off, uninstalling, trusting a file permanently) needs the OS admin prompt. Hold-to-confirm prevents accidents; it is not a security control.
- **History** redacts likely passwords and tokens from commands before saving. DNS lookups are kept only for blocked domains.

**Message style:** what happened, what we did, what you can do.
> **We stopped a command that tried to steal your passwords.** It came from Terminal and was closed right away. Nothing else is needed. *[See details]*

## Known limits (also stated in the README)

- Detect-and-kill can lose a race with a very fast command. The shell add-on closes this for typed or pasted commands only.
- macOS polling can miss very short processes. Apple's `eslogger` is not meant for apps, and true blocking needs an entitlement only Apple grants.
- DNS sees domains, not full addresses, so a bad page on a good site is not caught.
- The first Windows release may show a SmartScreen warning. Free signing comes from SignPath Foundation, which must accept the project and may require a prior release.

## Terminal experience

Download scripts are `haltward.sh` (macOS, Linux) and `haltward.ps1` (Windows). Both verify a checksum and signature before running anything.

| Command | Result |
|---|---|
| `haltward --try` | Runs from a temporary folder without admin. Scans files you pick, watches your own commands, reports only. No DNS, shell or startup changes. Cleans up on exit |
| `haltward --install` | Same result as double-clicking the installer: app, service, tray, uninstaller |
| `haltward --uninstall` | Restores DNS, removes the service, shell line and files. Asks what to do with quarantine |
| `haltward scan <path>` / `status` | Quick use without the window |

Uninstaller: **Windows** in Settings > Apps and Control Panel. **Linux** through the package manager. **macOS** has no such panel, so an "Uninstall Haltward" app goes in Applications.

## Interface

Screens: **Home** (status, last event, Scan), **Activity**, **Quarantine**, **Guards** (switches), **Settings**, plus the tray menu and first-run setup.

| Role | Light | Dark |
|---|---|---|
| 60% background | `#EFF3F6` | `#0F1520` |
| 30% sidebar, panels, text | `#1B2A41` | `#1D2838` |
| 10% actions, active state | `#2F5BEA` | `#7C9BFF` |

Red is reserved for real threats and always comes with an icon and words.

| You asked for | Where and how |
|---|---|
| Squircle, all corners | One `Squircle` component. Native CSS where supported, drawn SVG path elsewhere. Shadow and focus ring sit on an outer layer so they are not clipped |
| Toggle squash | Guard switches: the knob stretches in motion and settles |
| Hold to confirm | Restore, delete, turn off a guard. Release early to cancel; works by keyboard too |
| Tap pill glide | The active pill slides between sidebar items and filters |
| Skeleton handoff | Placeholders match final sizes and fade into content with no jump |
| Button progress | Scan and Update show real progress, then done or failed |
| Origin-aware menu | Menus grow from the control that opened them |
| Liquid heart | The "Trust this" button fills with liquid when pressed, no heart icon |

Reduced-motion settings replace movement with simple fades. Text contrast meets WCAG AA. Everything works by keyboard.

## Documentation blueprint

`README.md` is for people. `AGENTS.md` is the top file for any AI agent, and `CLAUDE.md` simply points to it.

```
AGENTS.md                 start here: rules, commands, links to everything below
docs/STATUS.md            each feature: planned / building / done / verified on which OS
docs/STRUCTURE.md         folder map and what each crate owns
docs/ARCHITECTURE.md      data flow, service protocol, permissions
docs/REQUIREMENTS.md      your decisions, goals, non-goals
docs/THREAT-MODEL.md      what is and is not protected
docs/DESIGN-SYSTEM.md     colours, squircle, motion, wording
docs/features/*.md        one per guard: behaviour, files, tests, limits
docs/PLATFORMS.md  RELEASING.md  THREAT-DATA.md
docs/decisions/*.md       short records of why
```

Each page opens with its purpose, status and related links. CI fails on broken links or on a feature missing from `STATUS.md`. A change is not finished until its docs are updated.

## Project layout

```
crates/  haltward-engine  haltward-platform  haltward-dns  haltward-ipc  haltwardd  haltward-cli
app/     src (React)   src-tauri
shell/   zsh  bash  fish  powershell
rules/   command rules, curated YARA, licence list
scripts/ haltward.sh  haltward.ps1
.github/workflows/  ci  release  threat-pack
```

## Build order

Each phase ends with working software, passing tests and updated docs.

0. **Foundation:** install Rust (missing on this Mac; the existing Command Line Tools are enough for desktop builds), set up git, workspace, docs and CI on all three systems.
1. **Risk checks, throwaway code:** (a) how many short processes macOS polling misses; (b) DNS takeover and recovery after a forced crash; (c) whether a free self-signed certificate keeps Mac permissions across updates, since ad-hoc signing loses them; (d) SVG squircles in each webview; (e) Enter-key checks in bash, fish and PowerShell. Only zsh is confirmed so far. If a check fails, I bring you the options before continuing.
2. **Engine + CLI:** verdicts, YARA-X, command rules, `scan`, `--try`.
3. **Service on macOS:** files, processes, quarantine, history, notifications.
4. **DNS guard**, then the **signed threat pack**.
5. **Interface:** design system and interactions first, then the screens.
6. **Shell add-on**, with a time limit so it never hangs a terminal.
7. **Windows and Linux** services and installers.
8. **Release:** automatic signing and updates, uninstallers, download page.

After approval, the first step is saving this design to `docs/superpowers/specs/` and writing the detailed task plan for phases 0 to 2. Later phases get their own once phase 1 answers the risks.

## Signing: what is automatic and what needs you

- **Automatic on every release:** update signing, checksums, Mac self-signing, Windows signing once accepted, Linux package signing.
- **Only you can do, once:** own the GitHub repository, submit the free SignPath application with two-factor login, and get a free abuse.ch key. I will prepare the text and steps for each. I will ask before anything is published.

## Verification

- **Engine:** unit tests first. EICAR (the harmless antivirus test file) must be caught; a large set of normal files and everyday developer commands must cause **zero** kills.
- **Commands:** harmless look-alikes of real attacks, using a local test server. No live malware on your Mac or in CI.
- **DNS:** test domain blocked, normal domain resolves, connection survives a forced crash, uninstall restores the exact original settings.
- **Install cycle on each OS:** `--try` leaves nothing behind; `--install` then `--uninstall` returns the machine to its earlier state.
- **Interface:** screenshots in light and dark, reduced motion, keyboard only, contrast check, on all three webviews.
- **Performance targets:** under 1% average CPU when idle, under 150 MB memory for the service, under 50 ms for a shell check.
- **Honest status:** macOS is tested on this machine. Windows and Linux are tested in CI and stay marked "not checked by hand" in `STATUS.md` until someone tries them on a real computer.
