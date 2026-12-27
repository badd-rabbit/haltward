# 0002: Risk checks

**Purpose:** what we learned before building. **Status:** complete on macOS; PowerShell waits for phase 7. **Related:** [status](../STATUS.md), [platforms](../PLATFORMS.md). Code is in [spikes](../../spikes/README.md).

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

PowerShell is not tested. Its hook is written and will be tested with Windows in phase 7. `python3 spikes/shell-hook/check.py` tests every shell it finds.
