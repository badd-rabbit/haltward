# Threat model

**Purpose:** what Haltward does and does not protect against. **Status:** describes the finished version 1. **Related:** [architecture](ARCHITECTURE.md), [status](STATUS.md)

## Protects against

- Fake pages that persuade someone to paste a harmful command (ClickFix).
- Known malware arriving in common folders.
- Connections to known bad domains.
- Common background scripts that hide, download and run something.

## Does not protect against

- **Speed.** Programs living under about 20 ms can be missed on macOS. A fast command can finish before it is stopped.
- **Most pasted pipelines, without the shell add-on.** `curl x | sh` typed in a terminal becomes two programs. The service joins them and stops the ones that download from a bare number address or decode a download. Others only cause a notification, because real installers look the same. A very quick pipeline can finish before it is joined. With the [shell add-on](features/shell-addon.md), the whole line is judged before any of it runs.
- **Late switches.** A program that replaces itself more than a second after starting is not looked at again.
- **Bad pages on good sites.** DNS shows names, not full addresses.
- **Apps using their own encrypted DNS**, and iCloud Private Relay. They skip the link check, and Haltward does not notice yet.
- **New threats.** The list knows what others have already reported. Most of its malware data is about Windows.
- **Determined obfuscation.** Variables built character by character, or unusual languages, can hide a command.
- **Malware already running in your account, on macOS.** It can stop or imitate the helper that checks Downloads and Desktop, so files there may go unchecked. Commands, links and shared folders are still guarded by the service.
- **Malware that already has admin rights.** It can disable Haltward.
