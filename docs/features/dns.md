# DNS guard

**Purpose:** block known bad websites for every app. **Status:** works, including on one Mac's real settings. Crash recovery was only tested with pretend settings. **Related:** [status](../STATUS.md), [threat data](../THREAT-DATA.md), [service](service.md), [risk checks](../decisions/0002-risk-checks.md)

**Code:** `crates/haltward-dns` (resolver, takeover), `crates/haltward-platform/src/dns.rs` (macOS settings), `crates/haltwardd/src/links.rs` (decisions). **Tests:** in each crate, and `crates/haltwardd/tests/service.rs`

A resolver on `127.0.0.1` answers "does not exist" for bad websites and passes everything else to the network's usual servers. Blocking a website blocks everything beneath it.

## Never leaving anyone offline

- The old settings are on disk before anything changes, and nothing changes unless the usual servers answer.
- Stopping, shutting down, turning links off and uninstalling restore them. Uninstalling stops if it cannot.
- A separate watchdog program checks every 2 seconds and restores them if the service dies. Measured after a force-kill: about 2.2 seconds.
- Putting Haltward in the Trash instead of uninstalling it also restores them within seconds, and the watchdog removes what is left.
- If its notes about the old settings are lost, it goes back to the network's own servers.
- If lookups keep failing, Haltward steps aside for a minute and tries again.
- A setting someone changed since is never overwritten. It becomes the new usual server. After three changes in ten minutes Haltward leaves the settings alone.

## Getting along with others

| Situation | What happens |
|---|---|
| VPN is the main connection | Haltward steps aside |
| Another app already answers on this computer | Haltward stays off and says so |
| New network | The old one is restored and the new one is used |
| Firefox | Told to use the system's DNS, unless its owner chose otherwise |

`blocked.haltward.invalid` is always blocked, for trying it out. Only blocked websites are written to history.

**Limits:** browsers with their own encrypted DNS, iCloud Private Relay and DNS profiles skip Haltward. Not tried yet: public Wi-Fi sign-in pages, IPv6-only networks, and company networks with their own search names.
