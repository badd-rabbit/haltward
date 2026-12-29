# Releasing

**Purpose:** signing and shipping. **Status:** built, nothing published yet. **Related:** [platforms](PLATFORMS.md), [updates](features/service.md), [plan](superpowers/plans/2026-12-30-phase-8.md), [risk checks](decisions/0002-risk-checks.md)

## Publish a version

1. Write the new version in `Cargo.toml`, `app/src-tauri/Cargo.toml`, `app/src-tauri/tauri.conf.json` and `app/package.json`. `scripts/check_docs.py` fails when they differ.
2. Upload it and wait for CI.
3. Ask the owner. Then push a tag, such as `v0.1.0`.

`release.yml` does the rest: it builds on each system, installs, updates, breaks and removes the result for real on those throwaway computers with `scripts/release/try.sh`, signs the files, publishes them together, and then publishes the download page. If one system fails, nothing is published. Starting it by hand on GitHub does everything except publishing.

After the first release, replace the build steps in the README with the commands from the download page.

GitHub sometimes has no free Mac. The job then fails with "not acquired by Runner". Start the failed jobs again.

## Files

| File | For |
|---|---|
| `haltward-macos.tar.gz`, `haltward-windows-x64.tar.gz`, `haltward-linux-x64.tar.gz` | Updates and the download scripts |
| `release.signed` | Tells installed copies about the new version |
| `checksums.txt`, `checksums.txt.sig` | Lets the download scripts check the archives |

## Signatures

| System | Free method | What people see |
|---|---|---|
| macOS | One long-lived self-signed certificate, valid until 2051 | Nothing, because the terminal downloads it. The apps keep their identity across updates, so macOS does not ask about Downloads again |
| Windows | None yet. [SignPath Foundation](https://signpath.org/terms) signs open source for free, if it accepts the project | The permission window names no maker |
| Linux | The archive is signed | Nothing |

## Keys

They are in `~/Library/Application Support/Haltward Signing` on the owner's Mac, and nowhere in this repository.

| File | GitHub secret | If it is lost |
|---|---|---|
| `release.key` | `HALTWARD_RELEASE_KEY` | Installed copies can never update again |
| `macos.p12` as base64 | `HALTWARD_MAC_P12` | macOS asks everyone about their folders again, and old download scripts stop working |
| `macos.password` | `HALTWARD_MAC_PASSWORD` | Same as above |
| `threat-pack.key` | `HALTWARD_PACK_KEY` | Installed copies can never receive a new threat list |

If one is stolen, someone else could sign a harmful version. Delete the GitHub secrets, make new keys, publish by hand, and tell people to install again.

## Only the owner can do

1. Keep a backup of the folder with the keys, for example on a drive that stays at home.
2. Allow each publication.
3. Turn on two-factor login on GitHub. Whoever has that account can publish.
4. Apply to SignPath Foundation, once there is a first release. The text is below.
5. If wanted, ask abuse.ch for written permission to use their data.

GitHub pauses scheduled jobs after 60 days without changes to a public repository. If the threat list stops updating, start the job again.

### Text for SignPath

> Haltward is a free, open source background guard for macOS, Windows and Linux. It stops dangerous commands, locks away known malware and blocks phishing websites, and explains each step in plain words. It is written in Rust, licensed under Apache-2.0, and has no accounts, no ads and no paid version. Releases are built only by GitHub Actions from the public repository. We ask for a certificate so that people on Windows can see that the program really comes from this project.
>
> Repository: https://github.com/badd-rabbit/haltward. Download page: https://badd-rabbit.github.io/haltward. Files to sign: `haltward.exe`, `haltwardd.exe`, `haltward-notifier.exe`, `haltward-window.exe`.

Agents prepare the text and steps, and ask before anything is published.
