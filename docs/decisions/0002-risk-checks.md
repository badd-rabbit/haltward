# 0002: Risk checks

**Purpose:** what we learned before building. **Status:** complete. Squircles in the Windows and Linux webviews were not measured. **Related:** [status](../STATUS.md), [platforms](../PLATFORMS.md). Code is in [spikes](../../spikes/README.md).

Measured 2026-12-27 on an Apple silicon Mac running macOS 27.3, with unoptimised builds.

## (a) Watching programs on macOS: works, with a change

| Method | Every | Seen at 5 ms | 20 ms | 50 ms | CPU, one core |
|---|---|---|---|---|---|
| Read every program | 10 ms | 37% | 97% | 100% | 35.1% |
| Read every program | 100 ms | 7% | 20% | 50% | 13.3% |
| List numbers, read new ones | 10 ms | 45% | 100% | 100% | 6.6% |
| List numbers, read new ones | 25 ms | 22% | 85% | 100% | 3.7% |

**Decision:** list numbers and read only new programs, every 25 ms. The optimised build then used 1.0% of one core and 9 MB of memory over 20 seconds, right at the 1% target.

## (b) DNS takeover and recovery: works on one network

Run by the owner on 2026-12-27 with `spikes/dns/check.sh`, on Wi-Fi that uses the router's DNS:

| Check | Result |
|---|---|
| A normal site loads through the local resolver | Yes |
| A blocked site does not | Yes |
| After the resolver is force-killed and settings are restored, a normal site loads | Yes, about 1 second |
| Original setting afterwards | Same as before (no DNS servers set by hand) |

**Decision:** go ahead with a local resolver. In this check the script knew about the crash and restored the settings itself. The real service must notice a crash on its own, so phase 4 needs a separate watchdog. Not tested: DNS servers set by hand, VPNs, IPv6-only networks, public Wi-Fi sign-in pages, and restarting the Mac while the resolver is in use.

## (c) Free signing on macOS: identity is stable

Two different builds signed with one self-signed certificate share one identity. Ad-hoc builds do not. Full Disk Access is no longer needed, see [0003](0003-private-folders-on-macos.md). Still to confirm by hand: that the folder permission survives an update.

## (d) Squircles: work

The drawn SVG shape, shadow and focus ring render correctly in the macOS webview, which also supports CSS `corner-shape`. Windows and Linux webviews are not tested.

## (e) Checking a command on Enter: works in four shells

zsh, bash 3.2, bash 5.3.20 and fish 4.10.0 all stop typed and pasted commands, and the next command still runs. One bash hook serves both versions.

The PowerShell hook was typed into Windows PowerShell 5.1 on a laptop on 2026-12-29. It stopped a pretend attack and let ordinary lines through, taking 70 to 90 ms with an unoptimised build. `python3 spikes/shell-hook/check.py` tests every shell it finds.

## (f) Watching programs on Windows: use the system's event feed

Measured 2026-12-28 on one Windows 11 laptop with 271 programs running, optimised builds, as administrator.

| Method | Seen, whole life about 33 ms | 55 ms | 85 ms | CPU when idle, one core |
|---|---|---|---|---|
| List programs every 10 ms | 35% | 100% | 100% | 53% |
| List programs every 25 ms | 25% | 72% | 100% | 35% |

| Kernel process events (ETW, `ferrisetw`) | Seen | Middle delay | Slowest | CPU when idle |
|---|---|---|---|---|
| Handed over every second, the default | 90 of 90 | 932 ms | 2198 ms | not measured |
| Every 100 ms | 90 of 90 | 96 ms | 515 ms | not measured |
| Every 20 ms | 90 of 90 | 24 ms | 433 ms | 1.56% |
| Every 5 ms | 90 of 90 | 10 ms | 431 ms | 1.56% |

Every event had the full command. The delay counts from before the program was started.

**Decision:** kernel process events, handed over every 20 ms. Listing costs far too much. `ferrisetw` needs no unsafe code from us. It reads the hand-over time in seconds, so the millisecond mode of Windows (`0x10`) must be switched on with it. Not tested: other tools using many trace sessions, and why a few events took over 400 ms.

## (g) Watching programs on Linux: follow the system's counter

Measured 2026-12-28 on one Ubuntu 26.04 computer with 570 programs running. Docker starts about 40 programs and threads there every second. Optimised builds, no admin rights.

| Method | Seen, whole life about 21 ms | 51 ms | CPU, one core |
|---|---|---|---|
| List `/proc` every 25 ms | 80% | 100% | 8.7% |
| Follow the counter every 10 ms, read arguments through `sysinfo` | 100% | 100% | 7.8% |
| The same, reading `/proc/PID/cmdline` directly | 100% | 100% | 4.3% |
| The same, and reading less often after a program's first 50 ms | 100% | 100% | 1.2% (whole service) |
| The same, every 15 ms | not measured again | not measured again | 0.9% (whole service) |

The service used 13 MB of memory. Programs that lived under 1 ms were almost never seen, as on macOS.

**Decision:** Linux gives out program numbers in order and shows the newest in `/proc/loadavg`. Reading that and looking only at new numbers is cheap and needs no special rights. A full list every 2 seconds catches numbers given out of order. Kernel events over netlink would also report the shortest programs, but only after they started, when their command can no longer be read.
