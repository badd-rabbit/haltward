# Command checks

**Purpose:** decide whether a terminal command is harmful. **Status:** done. **Related:** [status](../STATUS.md), [processes](processes.md), [shell add-on](shell-addon.md)

**Code:** `crates/haltward-engine/src/command.rs`, `shell.rs`. **Tests:** `crates/haltward-engine/tests/commands.rs`, `crates/haltward-engine/tests/windows_commands.rs`

The analyser splits a command the way a shell would and follows text through pipes, variables, files and nested commands. It never runs anything. That is how it tells `curl x | sh` from a commit message that mentions it.

| Rule | Verdict | Meaning |
|---|---|---|
| `hidden-download-run` | Dangerous | Hidden contents, a download and a run |
| `raw-address-run` | Dangerous | Runs a download from a public numeric address |
| `reverse-shell` | Dangerous | Gives remote control |
| `password-prompt-theft` | Dangerous | Fake password box, and the answer is sent or tested |
| `remote-mshta` | Dangerous | Windows runs a web page as a program |
| `remote-library` | Dangerous | Windows runs a program from elsewhere through one of its own parts |
| `hidden-window-download-run` | Dangerous | PowerShell downloads and runs in a hidden window |
| `download-run` | Unsure | Plain `curl … \| sh`, as real installers use |
| `encoded-run` | Unsure | Hidden contents with no visible download |
| `password-prompt` | Unsure | Password box alone |
| `too-long` | Unsure | Over 1 MB or nested more than 5 levels |

**Limits:** home-network addresses are never `raw-address-run`. Commands inside `docker run` or `ssh` are not judged. Embedded Python and AppleScript are searched only for simple launched commands.

**False-alarm check, 2026-12-27:** 57,767 lines from 232 scripts on the build Mac gave no findings.
