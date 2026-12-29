# Requirements

**Purpose:** what the owner asked for. **Status:** agreed 2026-12-27. **Related:** [design](superpowers/specs/2026-12-27-haltward-design.md), [status](STATUS.md)

## Decided by the owner

- A background guard, written in Rust, that finds malicious files, links and terminal commands.
- Public, free and open source. Signing is free and automatic.
- macOS, Windows and Linux first. Android and iPhone later.
- Links are checked by a local DNS guard.
- High-confidence threats: act first, then notify in clear, short, human words.
- Commands are detected and stopped just after they start. An optional shell add-on, offered during setup, checks them before they start.
- Rust service with a Tauri window.
- `--try` previews without installing. `--install` installs like a normal installer and adds an uninstaller.
- People install from the terminal. No installers to double-click, such as `.pkg`, `.exe` or `.deb` files (2026-12-30).
- 60-30-10 colours, Mist and cobalt. Squircle corners everywhere. Toggle squash, hold to confirm, tap pill glide, skeleton handoff, button progress, origin-aware menu and a liquid button.
- Linked Markdown that lets any AI agent follow the project.

## Chosen by the builder, open to change

The name Haltward, Apache-2.0, React with TypeScript and Motion, no accounts, no telemetry, English first.

## Not in version 1

Mobile apps, kernel drivers, full web-address inspection, cloud scanning, replacing the system antivirus.

## Targets

Under 1% average CPU when idle, under 150 MB of memory for the service, under 50 ms for a shell check, zero kills of everyday developer commands.
