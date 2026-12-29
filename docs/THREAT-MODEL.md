# Threat model

**Purpose:** what Haltward does and does not protect against. **Status:** describes the finished version 1. **Related:** [architecture](ARCHITECTURE.md), [status](STATUS.md)

## Protects against

- Fake pages that persuade someone to paste a harmful command (ClickFix).
- Known malware arriving in common folders.
- Connections to known bad domains.
- Common background scripts that hide, download and run something.

## Does not protect against

- **Speed.** Programs living under about 20 ms can be missed on macOS and Linux. A fast command can finish before it is stopped.
- **Most pasted pipelines, without the shell add-on.** `curl x | sh` typed in a terminal becomes two programs. The service joins them and stops the ones that download from a bare number address or decode a download. Others only cause a notification, because real installers look the same. A very quick pipeline can finish before it is joined. With the [shell add-on](features/shell-addon.md), the whole line is judged before any of it runs.
- **Programs on Windows that end at once.** Windows reports a new program after about 20 ms, and ending one takes longer than on a Mac. See the [measurements](decisions/0002-risk-checks.md).
- **`cmd` on Windows, before a command runs.** It gives nobody a chance to look at a line first, so only the background guard covers it. That includes the Run box.
- **Late switches.** A program that replaces itself more than a second after starting is not looked at again.
- **Bad pages on good sites.** DNS shows names, not full addresses.
- **Apps using their own encrypted DNS**, and iCloud Private Relay. They skip the link check, and Haltward does not notice yet.
- **New threats.** The list knows what others have already reported. Most of its malware data is about Windows.
- **Determined obfuscation.** Variables built character by character, or unusual languages, can hide a command.
- **Malware already running in your account, on macOS.** It can stop or imitate the helper that checks Downloads and Desktop, so files there may go unchecked. Commands, links and shared folders are still guarded by the service.
- **Changes on Windows while files are not guarded.** Malware can set the times of a file back. If it changes a file that had passed, while the guard is off, the change can go unnoticed. Changes made while the guard runs are always checked.
- **A stolen release key.** Installed copies trust whoever holds the key that signs new versions. It is kept on the owner's Mac and in GitHub's secrets, so someone who takes over either could send out a harmful version. Turning updates off avoids that, but also stops fixes.
- **Malware that already has admin rights.** It can disable Haltward.
