# Releasing

**Purpose:** signing and shipping. **Status:** planned for phase 8. **Related:** [platforms](PLATFORMS.md), [risk checks](decisions/0002-risk-checks.md)

| System | Free method | What people see |
|---|---|---|
| macOS | One long-lived self-signed certificate | "Open Anyway" once. The app's identity stays the same across updates |
| Windows | [SignPath Foundation](https://signpath.org/terms), if it accepts the project | Possible SmartScreen warning before that |
| Linux | Signed packages | Nothing |

`haltward --package FILE` writes the Linux package from the programs next to it. It holds the window and the threat list only if those were built or copied there first.

Do not use ad-hoc signing on macOS: each build gets a new identity, so permissions are lost on update.

Losing the update key or the macOS certificate would break updates for everyone, so both need a safe backup held by the owner.

## Only the owner can do

1. Create the GitHub repository. Done: [badd-rabbit/haltward](https://github.com/badd-rabbit/haltward).
2. Apply to SignPath Foundation, with two-factor login.
3. Keep a backup of the threat list signing key. It is in `~/Library/Application Support/Haltward Signing/threat-pack.key` on the owner's Mac and in the GitHub secret `HALTWARD_PACK_KEY`. Without it, installed copies can never receive a new list.
4. If wanted, ask abuse.ch for written permission to use their data.

GitHub pauses scheduled jobs after 60 days without changes to a public repository. If the threat list stops updating, start the job again.

Agents prepare the text and steps, and ask before anything is published.
