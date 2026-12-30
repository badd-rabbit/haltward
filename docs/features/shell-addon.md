# Shell add-on

**Purpose:** check typed or pasted commands before they run. **Status:** done for zsh, bash and fish on macOS and Linux. Windows PowerShell 5.1 was tried by typing. **Related:** [status](../STATUS.md), [commands](commands.md), [terminal app](cli.md), [risk checks](../decisions/0002-risk-checks.md)

**Code:** `shell/` (one script per shell), `crates/haltward-cli/src/shell.rs` (on and off), `check_entered` in `main.rs`. **Tests:** `crates/haltward-cli/tests/shell.py` drives real terminals and runs as part of `cargo test`

## What it does

| Verdict | When Enter is pressed |
|---|---|
| Clear | Nothing is shown |
| Unsure | One line says why, and the command runs |
| Dangerous | The line is emptied, nothing runs, and the reason is shown. The guard adds it to the history |

There is no "run it anyway". Someone who is being tricked would press it. `haltward shell off` and a new window is the way around a mistake.

## On and off

- Off until accepted. Offered after `haltward --install`, on the window's first run, and as Terminal under Guards.
- `haltward shell on` adds one marked line to the profile of zsh, bash or fish, for the shells in use. Settings left for a shell that is not installed do not count. `haltward shell off` removes it. Neither needs a password, and both refuse to run as root.
- A profile that is a link stays a link. One that cannot be written is left alone, and the line to add by hand is shown.
- Uninstalling removes the line for the person at the screen. For anyone else it finds no script and does nothing.
- The scripts are inside `/Library/Application Support/Haltward/Haltward.app`, where only an administrator can change them. On Linux they are in `/usr/lib/haltward/shell`.

## Never in the way

- The line goes through standard input, so other programs cannot see it.
- The check gives up after 50 ms, says the command is unchecked, and lets it run.
- Measured on one Mac on 2026-12-28, 300 checks each: usually 7 ms, 99 of 100 under 11 ms. The very first run after installing took 554 ms, because macOS looks at a new program before starting it. The 50 ms only count once it has started.

| Shell | How | Tested |
|---|---|---|
| zsh 5.9 | `line-finish` hook, next to other people's hooks | Typed, pasted, unfinished lines, vi mode |
| bash 4 and later | Enter first runs the check, then accepts the line | Typed, pasted, vi mode, on 5.3 |
| bash 3.2 (macOS) | `DEBUG` trap, armed after each prompt | Typed, vi mode |
| fish | Enter runs the check and `execute` as one step, so keys typed ahead stay apart | Typed, pasted, vi mode, on 4.10. The fish 3 key code is untested |
| bash on Linux | As bash 4 and later. Only `.bashrc` gets the line, because the desktop reads the sign-in files itself | Typed, pasted, vi mode, on Ubuntu 26.04 |
| Windows PowerShell 5.1 | Enter first runs the check, then accepts the line. It needs PSReadLine, which comes with Windows | Typed, on one Windows 11 laptop. Pasted text, vi mode and PowerShell 7 are untested |

## Limits

- It protects against mistakes and tricks, not against malware that already runs as this person: that can change the profile too.
- Only terminal windows opened after turning it on. Scripts and editors' own command boxes are not covered.
- Bash 4 and later sees each line of an unfinished command alone, so an attack split with `\` can pass. Pasted text arrives as one piece and is checked whole.
- Bash 3.2 also checks pasted lines one by one. It sees only the first part of a line that starts with a space when the history ignores those, and it steps aside when the profile already has a `DEBUG` trap.
- A profile that sets its own Enter key after Haltward's line replaces the check in bash and fish.
- PowerShell runs no profile at all where scripts are switched off, which is how Windows starts out. `haltward shell on` then changes nothing and shows the command that allows it.
- If something else already handles Enter in PowerShell, the add-on leaves it alone and says so.
- A profile saved as UTF-16 is not changed. Add the line by hand there.
- `cmd` cannot be covered.
- The background guard still watches all of these.
