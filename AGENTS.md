# Haltward: start here

**Purpose:** the entry point for any AI agent or person working on Haltward. **Status:** all phases built, nothing released yet, see [STATUS](docs/STATUS.md).

Haltward is a background guard for macOS, Windows and Linux. A Rust service detects malicious files, links and commands. A Tauri window shows what happened.

## Rules that must not be broken

1. Only a `Dangerous` verdict may lead to action. `Unsure` only notifies.
2. Everyday developer commands must never be `Dangerous`. Add a test for every false alarm.
3. A file or command that was not fully checked is never reported as clear.
4. `haltward --try` changes nothing and leaves nothing behind.
5. DNS settings are saved before they are changed and restored on every exit path.
6. No live malware anywhere. Assemble the EICAR test text at run time.
7. Nothing about the user leaves the machine. Redact commands before showing or saving them.
8. Never load precompiled YARA rules from outside. Verify the signature, then compile from source.
9. Messages say what happened, what we did and what to do, in plain words.
10. Never put a signing key in the repository, a log or a message.
11. Ask the owner before publishing, releasing or creating accounts.

## How to work

1. Read [STATUS](docs/STATUS.md) for the next piece, then its page under `docs/features/`.
2. Write a failing test, then the code.
3. Run the checks below.
4. Update the feature page and STATUS in the same change. A new code file also needs a place in [STRUCTURE](docs/STRUCTURE.md). Mark something verified only on systems where it was really run.

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
python3 scripts/check_docs.py
```

For the window, run these in `app` (once `npm ci` has run), and the three cargo checks again in `app/src-tauri`, which is its own workspace:

```bash
npm run check
npm test
npm run tauri build
```

On a computer where Haltward is installed, the tests with pretend attacks can fail, because the real guard gets there first. On Linux those are `dangerous_commands_end_and_ordinary_ones_carry_on`, `a_dangerous_file_is_held_restored_and_deleted`, `a_guard_that_is_off_leaves_files_alone_and_catches_up_later`, `preview_reports_new_and_already_running_commands_without_touching_anything` and `scan_reports_and_sets_the_exit_code`. On macOS they are the first and the fourth of these, on Windows the first. `haltward history` then shows the pretend attack. GitHub runs them without it.

To look for false alarms, feed real scripts to the tuning aid:

```bash
cat some-scripts/*.sh | cargo run -p haltward-engine --example judge_lines
```

To try the service without admin rights or touching real programs, run a copy that judges only what one program starts:

```bash
cargo run -p haltwardd -- --data /tmp/haltward-test --only-under $$ --watch /tmp/haltward-inbox
```

Point the terminal app or the window at it with `HALTWARD_SOCKET=/tmp/haltward-test/socket`.

## Map

The design and the plans record what was intended on their day, and stay as they were. Where they differ from the other pages, the other pages are right.

| Page | Read it for |
|---|---|
| [STATUS](docs/STATUS.md) | What is done, building or planned, and where it was tested |
| [REQUIREMENTS](docs/REQUIREMENTS.md) | What the owner decided |
| [STRUCTURE](docs/STRUCTURE.md) | Which folder owns what |
| [ARCHITECTURE](docs/ARCHITECTURE.md) | How the parts talk and which permissions they hold |
| [THREAT-MODEL](docs/THREAT-MODEL.md) | What is and is not protected |
| [DESIGN-SYSTEM](docs/DESIGN-SYSTEM.md) | Colours, squircles, motion and wording |
| [PLATFORMS](docs/PLATFORMS.md) | Differences between systems |
| [Why Rust and Tauri](docs/decisions/0001-rust-and-tauri.md) | The approach, and what else was considered |
| [Risk checks](docs/decisions/0002-risk-checks.md) | Measurements behind how programs are watched, signing and the shell add-on |
| [Private folders on macOS](docs/decisions/0003-private-folders-on-macos.md) | Why a helper checks Downloads and Desktop, on Mac only |
| [THREAT-DATA](docs/THREAT-DATA.md) | Where detection data comes from |
| [GITHUB-CHECKS](docs/GITHUB-CHECKS.md) | What runs on GitHub, what red means, and every cause so far |
| [RELEASING](docs/RELEASING.md) | Signing, updates and what only the owner can do |
| [Design](docs/superpowers/specs/2026-12-27-haltward-design.md) | The design as approved at the start |
| [Plan, phases 0 to 2](docs/superpowers/plans/2026-12-27-phases-0-to-2.md) | The detailed tasks |
| [Plan, phase 3](docs/superpowers/plans/2026-12-27-phase-3.md) | The Mac background service |
| [Plan, phase 4](docs/superpowers/plans/2026-12-27-phase-4.md) | The DNS guard and threat list |
| [Plan, phase 5](docs/superpowers/plans/2026-12-28-phase-5.md) | The window, tray and first run |
| [Plan, phase 6](docs/superpowers/plans/2026-12-28-phase-6.md) | The shell add-on |
| [Plan, phase 7](docs/superpowers/plans/2026-12-28-phase-7.md) | Windows and Linux |
| [Plan, phase 8](docs/superpowers/plans/2026-12-30-phase-8.md) | Downloads, signing, updates and the download page |
