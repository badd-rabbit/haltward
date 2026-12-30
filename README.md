# Haltward

Haltward sits quietly in the background and steps in when something on your computer looks dangerous: a file you shouldn't open, a website that steals passwords, or a command that a fake "prove you're human" page talked you into pasting.

When it stops something, it tells you in one or two plain sentences. No scores, no scary red dashboards.

It's free, it's open source, and there's no account. It doesn't send your files, commands or browsing anywhere. The only things it does online by itself are downloading its threat list and looking for a new version, once a day.

## Before you rely on it

This is an early version, so here's where it honestly stands.

The background guard works on **Mac**, on **Linux** (Ubuntu and Debian) and on **Windows**. The Mac one has had the most use. The Linux one is new, and the Windows one is brand new and has hardly been used outside of tests.

It also isn't a replacement for your antivirus. Keep that switched on.

[What works and where it was tested](docs/STATUS.md) is kept up to date.

## What it does

- **Commands.** It notices programs as they start and stops the ones that follow a known attack pattern, like downloading something hidden and running it straight away.
- **Files.** It checks new files in places like Downloads and Desktop. Exact copies of known malware get locked away, and you can get them back if it was a mistake.
- **Links.** It checks website names for every app and refuses the ones on a list of about 375,000 phishing sites. If Haltward ever crashes, a second small program puts your internet settings back within a few seconds.

If it's only suspicious and not sure, it tells you and leaves the decision to you.

## Install on a Mac

You need macOS 14 or newer. Everything happens in the terminal. The script downloads Haltward and checks its signature before anything runs.

**1. See what it would do, without changing anything.** Press Control-C when you've seen enough.

```bash
curl -fsSLO https://badd-rabbit.github.io/haltward/haltward.sh
sh haltward.sh --try
```

**2. Install it.** It asks for your Mac password, because a guard needs more access than a normal app.

```bash
sh haltward.sh --install
```

**3. Click Allow, twice.** macOS asks whether Haltward may look in your Downloads folder, then your Desktop. That's how it checks new files there.

Clicked Don't Allow by accident? Open System Settings > Privacy & Security > Files & Folders, find Haltward, and switch both folders on. Give it a minute to notice.

**4. Check that it's working.** Open Haltward from Applications, or look for the little gate in your menu bar. It's shut when everything is on. In the terminal, this says the same:

```bash
haltward status
```

You can also try a made-up website that Haltward always blocks. The command should fail, and you should get a notification:

```bash
ping -c 1 blocked.haltward.test
```

**5. If you use the terminal, turn on the command check.** The installer offers this too. Haltward then looks at each command when you press Enter, before it runs, and stops the dangerous ones. It works in zsh, bash and fish, in every terminal window you open from then on.

```bash
haltward shell on
```

The notification shows up under the name "Script Editor" for now. That's normal.

## Install on Windows

This was built on Windows 11, for Intel and AMD processors.

**1.** Open PowerShell and see what it would do, without changing anything:

```powershell
irm https://badd-rabbit.github.io/haltward/haltward.ps1 -OutFile haltward.ps1
powershell -ExecutionPolicy Bypass -File haltward.ps1 --try
```

**2.** Install it. Windows asks for your permission. The window names no maker yet, because Haltward doesn't have a Windows certificate:

```powershell
powershell -ExecutionPolicy Bypass -File haltward.ps1 --install
```

**3.** Open a new window and check that it's working. The second line should say that the name does not exist, because Haltward always blocks that made-up website:

```powershell
haltward status
Resolve-DnsName blocked.haltward.test
```

If you use PowerShell a lot, `haltward shell on` also checks each command before it runs. The older `cmd` window can't do that.

## Install on Linux

The guard needs Ubuntu 22.04, Debian 12 or something newer based on them, with an Intel or AMD processor.

**1.** See what it would do, without changing anything:

```bash
curl -fsSLO https://badd-rabbit.github.io/haltward/haltward.sh
sh haltward.sh --try
```

**2.** Install it. This makes a normal package and hands it to `apt`, so it asks for your password:

```bash
sh haltward.sh --install
```

**3.** Check that it's working. The `ping` should fail, because Haltward always blocks that made-up website:

```bash
haltward status
ping -c 1 blocked.haltward.test
```

If you use the terminal a lot, `haltward shell on` also checks each command before it runs.

## Build it yourself

You don't have to, but you can. It's mostly waiting, and needs about 6 GB of free space. First get the tools:

- **Mac:** run `xcode-select --install`, then get [Rust](https://rustup.rs) and [Node](https://nodejs.org).
- **Linux:** run `sudo apt install build-essential git curl libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev`, then get [Rust](https://rustup.rs) and [Node 22 or newer](https://nodejs.org/en/download).
- **Windows:** get the [Visual Studio Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/) with "Desktop development with C++". Then run `winget install` for `Git.Git`, `Rustlang.Rustup` and `OpenJS.NodeJS.LTS`.

Open a new terminal window. On a Mac:

```bash
git clone https://github.com/badd-rabbit/haltward.git
cd haltward
cargo build --release --workspace
(cd app && npm ci && npm run tauri build)
./target/release/haltward --install
```

On Linux, add `-- --no-bundle` after `tauri build`. On Windows:

```powershell
git clone https://github.com/badd-rabbit/haltward.git
cd haltward
cargo build --release --workspace
cd app
npm.cmd ci
npm.cmd run tauri build -- --no-bundle
cd ..
.\target\release\haltward --install
```

Without the `app` part you get everything except the window. On Linux that isn't based on Ubuntu or Debian you only get the manual checks: run `cargo install --locked --path crates/haltward-cli` instead.

A newer published version replaces the one you built. To keep yours, run `haltward guard updates off`.

## Everyday use

These work everywhere:

| Type this | To |
|---|---|
| `haltward scan PATH` | Check a file or folder |
| `haltward check-command "COMMAND"` | Ask about a command before you run it. It won't be run |
| `haltward --try` | Watch in preview mode, changing nothing |

These need the background guard:

| Type this | To |
|---|---|
| `haltward status` | See what's switched on and what was found on this computer |
| `haltward update` | Look for a new version and install it |
| `haltward history` | See what it found and did |
| `haltward quarantine` | List locked-away files. Add `restore NUMBER` or `delete NUMBER` |
| `haltward links allow example.com` | Stop blocking a website |
| `haltward shell on` | Check commands before they run. `off` stops that |
| `haltward guard links off` | Pause link checking. `on` brings it back. Also works for `files`, `commands` and `updates` |

The window does all of this too, apart from checking a command. Anything that lowers the background guard asks for your password, or on Windows for your permission.

## Updating and removing

Haltward looks for a new version every day and installs it by itself, after checking its signature. To look right away, run `haltward update` or use the button under Settings. To turn this off, run `haltward guard updates off`.

To remove it from a Mac, open "Uninstall Haltward" in Applications. On Linux, use your software app or `sudo apt remove haltward`. On Windows, open Settings > Apps. `haltward --uninstall` works everywhere too. Your internet settings go back to how they were.

## If something goes wrong

**A website won't open.** Run `haltward history` to see if Haltward blocked it. If you're sure it's safe, run `haltward links allow` followed by the website name.

**Nothing opens at all.** Run `haltward links off`. If that doesn't help, restart the computer on Linux or Windows. On a Mac, open System Settings > Network, choose your connection, then Details > DNS, and remove `127.0.0.1` if it's there.

**It won't let me run a command I trust.** Run `haltward shell off`, open a new terminal window, and run it there. The background guard may still stop it.

**It stopped something harmless.** Sorry about that. Please open an issue with the line from `haltward history`. Those reports are the most useful ones.

## What it can't do

Haltward looks at website names, so it can't spot one bad page on a good site. Browsers and VPNs that do their own private lookups skip the link check. A very fast command can finish before Haltward gets to it, unless the command check is on and you typed or pasted it yourself. The [threat model](docs/THREAT-MODEL.md) has the full list.

## Thanks

The threat list is built from [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) (MIT) and [signature-base](https://github.com/Neo23x0/signature-base) by Florian Roth and others (Detection Rule License 1.1). Their licences are in [rules/licences](rules/licences).

## Helping out

Start with [AGENTS.md](AGENTS.md). It explains the project to people and AI helpers alike. Haltward is licensed under [Apache-2.0](LICENSE).
