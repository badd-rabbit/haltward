# DNS guard

**Purpose:** block known bad websites for every app. **Status:** works, including on one Mac's real settings. A real crash was tried on Linux. On macOS and Windows it was only tested with pretend settings. **Related:** [status](../STATUS.md), [threat data](../THREAT-DATA.md), [service](service.md), [risk checks](../decisions/0002-risk-checks.md)

**Code:** `crates/haltward-dns` (resolver, takeover), `crates/haltward-platform/src/dns_macos.rs`, `dns_linux.rs` and `dns_windows.rs` (settings), `crates/haltwardd/src/links.rs` (decisions). **Tests:** in each crate, and `crates/haltwardd/tests/service.rs`

A resolver on `127.0.0.1` answers "does not exist" for bad websites and passes everything else to the network's usual servers. Blocking a website blocks everything beneath it.

## Never leaving anyone offline

- The old settings are on disk before anything changes, and nothing changes unless the usual servers answer.
- Stopping, shutting down, turning links off and uninstalling restore them. Uninstalling stops if it cannot.
- A separate watchdog program checks every 2 seconds and restores them if the service dies. Measured after a force-kill: about 2.2 seconds.
- Putting Haltward in the Trash instead of uninstalling it also restores them within seconds, and the watchdog removes what is left.
- If its notes about the old settings are lost, it goes back to the network's own servers.
- If lookups keep failing, Haltward steps aside for a minute and tries again.
- A setting someone changed since is never overwritten. It becomes the new usual server. After three changes in ten minutes Haltward leaves the settings alone.

## On Linux

One file in `/run/systemd/resolved.conf.d` tells `systemd-resolved` to ask Haltward. Deleting it restores everything, and so does restarting the computer, because `/run` starts empty. Names that a connection claims for itself, such as those of a company network, still go to that connection. The setting covers all connections at once, and Haltward asks the servers of every connection that leads to the internet, the preferred one first.

After a force-kill on one Ubuntu computer, systemd put the old settings back in under 0.1 seconds and started the guard again a second later. The watchdog is there in case that fails.

The service must not be ordered after `systemd-resolved`. Stopping reloads that service, systemd holds the reload back until Haltward has stopped, and no website opens while both wait. The first version did this and took three minutes to stop.

Without `systemd-resolved`, or with DNS over TLS, website checking is paused and says why.

## On Windows

One rule in the name resolution policy sends every lookup to Haltward. The settings of each connection stay as they are. Windows keeps the rule in memory only, so a restart always removes it.

After a crash in a test with pretend settings, the watchdog restored them in 2.5 seconds. On one laptop the real rule was added and removed, and lookups worked during and after.

Rules set by an organisation make Windows ignore ours, so website checking is then paused and says why.

## Getting along with others

| Situation | What happens |
|---|---|
| VPN is the main connection | Haltward steps aside |
| Another app already answers on this computer | Haltward stays off and says so |
| New network | The old one is restored and the new one is used |
| Firefox | Told to use the system's DNS, unless its owner chose otherwise |

`blocked.haltward.test` is always blocked, for trying it out. It ends in `.test` because systemd-resolved answers `.invalid` names itself, without asking Haltward. Only blocked websites are written to history.

**Limits:** browsers with their own encrypted DNS, iCloud Private Relay and DNS profiles skip Haltward. Not tried yet: public Wi-Fi sign-in pages, IPv6-only networks, and company networks with their own search names.
