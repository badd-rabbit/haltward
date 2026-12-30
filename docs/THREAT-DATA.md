# Threat data

**Purpose:** where detection data comes from. **Status:** works. Rebuilt daily on GitHub. **Related:** [file scanning](features/files.md), [DNS guard](features/dns.md), [releasing](RELEASING.md)

**Code:** `crates/haltward-pack` (format and builder), `crates/haltwardd/src/threats.rs` (loading and updating), `.github/workflows/threat-pack.yml` (daily job)

## Sources in use

| Source | Data | Licence |
|---|---|---|
| [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) | Phishing websites | MIT. It asks apps to download once and share from their own server, which the daily job does. It cannot vouch for the origin of every entry |
| [signature-base](https://github.com/Neo23x0/signature-base) | YARA rules and malware fingerprints | Detection Rule License 1.1. Authors must be credited, so their names appear with every match |

Used only while building, never republished: the [Tranco](https://tranco-list.eu) popularity list and the [Public Suffix List](https://publicsuffix.org).

## Sources left out

Checked on 2026-12-27. A source is left out unless republishing is clearly allowed.

| Source | Why |
|---|---|
| URLhaus, MalwareBazaar, ThreatFox | The abuse.ch terms do not allow republishing without written consent. Asking for it is worth doing |
| OpenPhish | Personal use only |
| HaGeZi lists | GPL-3.0, which does not fit an Apache-2.0 project |
| Elastic rules | Elastic License, not open source |

## What the builder removes

- Popular websites. The raw list contained `amazon.ie` and Netflix's video address. Pages hosted on popular platforms stay blocked.
- Numeric addresses, broken names, and names already covered by a shorter one.
- Rule files with an unclear or closed licence, or that do not load.
- Rules their author scores below 75, and rules that match any known harmless file.
- Fingerprints noted as outdated or vulnerable rather than malicious.

If GitHub has no free Mac, that day's list is missed and [tried again](GITHUB-CHECKS.md). Installed copies keep the one they have.

The build fails if a source shrinks too much or an important website would be blocked.

First build: 375,516 websites, 1,016 fingerprints, 3,357 rules, 4.7 MB. No rule matched 3,708 harmless files. Most rules and fingerprints concern Windows malware, and fresh malware is usually missing.

## How the app trusts it

- The file is signed with Ed25519, and the signature is checked before anything else is read. The public key is `rules/threat-pack.pub`.
- An older list never replaces a newer one. A damaged download leaves the current list in place.
- Rules in the list only lead to `Unsure`. Only exact fingerprints and built-in rules lead to action.

## Build one by hand

```bash
cargo run --release -p haltward-pack -- build --key KEY_FILE --work target/pack --out target/release/threats.pack --harmless /usr/bin
```
