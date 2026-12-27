# Shell add-on

**Purpose:** check typed or pasted commands before they run. **Status:** planned for phase 6. **Related:** [status](../STATUS.md), [commands](commands.md), [risk checks](../decisions/0002-risk-checks.md)

- Offered during setup, off until accepted. Adds one line to the shell profile, removed on uninstall.
- Asks `haltward check-command` through standard input, so the command is not visible to other programs.
- Has a time limit of 50 ms and lets the command through if there is no answer.

| Shell | State |
|---|---|
| zsh | Works, typed and pasted |
| bash 3.2 (macOS) | Works, typed and pasted |
| bash 5.3 | Works, typed and pasted |
| fish 4.10 | Works, typed and pasted |
| PowerShell | Hook written, not tested |
