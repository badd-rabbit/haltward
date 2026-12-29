# Terminal app

**Purpose:** use Haltward without the window. **Status:** done on macOS, Linux and Windows. **Related:** [status](../STATUS.md), [files](files.md), [commands](commands.md)

**Code:** `crates/haltward-cli/src`. **Tests:** `crates/haltward-cli/tests/cli.rs`, `shell.py`

| Command | State |
|---|---|
| `haltward --try [PATH] [--seconds N]` | Done |
| `haltward scan PATH [--json]` | Done |
| `haltward check-command [COMMAND]` | Done. Reads standard input when no command is given |
| `haltward status` | Done. Also counts what was found on this computer, zeros included: for you, or for everyone when an administrator asks. Exits with 2 when a guard needs attention |
| `haltward update` | Done, untried on an installed copy. No password. See [service](service.md) |
| `haltward history` | Done |
| `haltward quarantine [restore NUMBER, delete NUMBER]` | Done. Restoring asks for a password |
| `haltward guard commands, files, links, updates on` or `off` | Done. Asks for a password |
| `haltward shell [on, off]` | Done. No password. Alone it shows the state, and exits with 1 when off. See [shell add-on](shell-addon.md) |
| `haltward links on`, `off`, `allow SITE` | Done. Asks for a password |
| `haltward --install`, `--uninstall [--quarantine keep, delete]` | Done. See [service](service.md) |
| `haltward --package FILE` | Linux only: writes the `.deb` without installing it |

On Windows, everything above that asks for a password asks for permission instead. The command then runs a hidden copy of itself as administrator and repeats what it said. Saying no exits with 126 and changes nothing.

Scans use the threat list of the installed Haltward, or only the built-in checks without it.

Exit codes: 0 clear, 1 dangerous, 2 could not finish, 3 unsure.

Control characters are removed from file names and commands before printing, and likely secrets are hidden.
