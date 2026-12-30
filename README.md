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

Everything happens in the terminal. There's no ready-made version to download yet, so you'll build it yourself. It's mostly waiting. You need about 6 GB of free space.

**1. Get Apple's command line tools.** If you already have them, this just says so.

```bash
xcode-select --install
```

**2. Get Rust**, the language Haltward is written in. Accept the default choice, then open a new Terminal window.

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

**3. Get Node**, which builds the window. Download the LTS version from [nodejs.org](https://nodejs.org) and click through the installer.

**4. Download and build Haltward.**

```bash
git clone https://github.com/badd-rabbit/haltward.git
cd haltward
cargo build --release --workspace
(cd app && npm ci && npm run tauri build)
```

Prefer the terminal? Skip Node and the last line. Haltward works without its window.

**5. See what it would do, without changing anything.** Press Control-C when you've seen enough.

```bash
./target/release/haltward --try
```

**6. Install it.** It asks for your Mac password, because a guard needs more access than a normal app.

```bash
./target/release/haltward --install
```

**7. Click Allow, twice.** macOS asks whether Haltward may look in your Downloads folder, then your Desktop. That's how it checks new files there.

Clicked Don't Allow by accident? Open System Settings > Privacy & Security > Files & Folders, find Haltward, and switch both folders on. Give it a minute to notice.

**8. Check that it's working.** Open Haltward from Applications, or look for the little gate in your menu bar. It's shut when everything is on. In the terminal, this says the same:

```bash
haltward status
```

You can also try a made-up website that Haltward always blocks. The command should fail, and you should get a notification:

```bash
ping -c 1 blocked.haltward.test
```

**9. If you use the terminal, turn on the command check.** The installer offers this too. Haltward then looks at each command when you press Enter, before it runs, and stops the dangerous ones. It works in zsh, bash and fish, in every terminal window you open from then on.

```bash
haltward shell on
```

The notification shows up under the name "Script Editor" for now. That's normal.

## Install on Windows

This was built on Windows 11. You need about 6 GB of free space.

**1.** Install the [Visual Studio Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/) and pick "Desktop development with C++".

**2.** Install Git, Rust and Node from PowerShell, then open a new window:

```powershell
winget install Git.Git
winget install Rustlang.Rustup
winget install OpenJS.NodeJS.LTS
```

**3.** Download and build Haltward:

```powershell
git clone https://github.com/badd-rabbit/haltward.git
cd haltward
cargo build --release --workspace
cd app
npm.cmd ci
npm.cmd run tauri build -- --no-bundle
cd ..
```

Without the `app` part you get everything except the window.

**4.** See what it would do, without changing anything:

```powershell
.\target\release\haltward --try
```

**5.** Install it. Windows asks for your permission:

```powershell
.\target\release\haltward --install
```

**6.** Open a new window and check that it's working. The second line should say that the name does not exist, because Haltward always blocks that made-up website:

```powershell
haltward status
Resolve-DnsName blocked.haltward.test
```

If you use PowerShell a lot, `haltward shell on` also checks each command before it runs. The older `cmd` window can't do that.

## Install on Linux

The guard needs Ubuntu, Debian or something based on them. On other kinds of Linux you get the manual checks: do steps 1 to 3, then run `cargo install --locked --path crates/haltward-cli`. You need about 6 GB of free space.

**1.** Install what the build needs:

```bash
sudo apt install build-essential git curl libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev
```

**2.** Install Rust, then open a new terminal:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

You also need Node 22 or newer for the window. Get it from [nodejs.org](https://nodejs.org/en/download).

**3.** Download Haltward:

```bash
git clone https://github.com/badd-rabbit/haltward.git
cd haltward
```

**4.** Build it. Without the last line you get everything except the window:

```bash
cargo build --release --workspace
(cd app && npm ci && npm run tauri build -- --no-bundle)
```

**5.** See what it would do, without changing anything:

```bash
./target/release/haltward --try
```

**6.** Install it. This makes a normal package and hands it to `apt`, so it asks for your password:

```bash
./target/release/haltward --install
```

**7.** Check that it's working. The `ping` should fail, because Haltward always blocks that made-up website:

```bash
haltward status
ping -c 1 blocked.haltward.test
```

If you use the terminal a lot, `haltward shell on` also checks each command before it runs.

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

To update on a Mac, run this in the `haltward` folder:

```bash
git pull && cargo build --release --workspace && (cd app && npm ci && npm run tauri build) && ./target/release/haltward --install
```

macOS may ask you to click Allow again afterwards. On Linux the same line works with `-- --no-bundle` added after `tauri build`. On Windows, run `git pull`, then repeat step 3 from `cargo build` and step 5.

Once there are ready-made versions, Haltward will look for a new one every day and install it by itself, after checking its signature. `haltward update` and the button under Settings look right away. Until then they say that no new version has been published yet. To keep a version you built yourself, run `haltward guard updates off`.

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
