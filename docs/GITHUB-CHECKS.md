# GitHub checks

**Purpose:** what runs on GitHub, and what to do when it is red. **Status:** works. On 2026-12-30 the retry started a release test again that had no Mac, and it then passed. A second retry in a row is untried. **Related:** [releasing](RELEASING.md), [threat data](THREAT-DATA.md), [status](STATUS.md)

**Code:** `.github/workflows`, `.github/actions/window/action.yml`, `scripts/retry.sh`, `scripts/check_docs.py`, `scripts/release/try.sh`

| Workflow | Starts | Does |
|---|---|---|
| CI, `ci.yml` | Every upload and pull request | Docs check, then format, lints and tests on macOS, Windows and Linux, for the guard and the window |
| Release, `release.yml` | A version tag, or by hand | Builds, then installs, updates, breaks and removes Haltward for real. Only a tag publishes |
| Threat list, `threat-pack.yml` | Every day, or by hand | Rebuilds, signs and publishes the [threat list](THREAT-DATA.md) |
| Download page, `pages.yml` | After a release, or by hand | Publishes the page |
| Try again, `retry.yml` | After the first three, when they did not pass | Starts jobs again that never got a computer |

## When something is red

1. Open the run and look at the job. If it was cancelled after 15 minutes without a single step, and says "not acquired by Runner", GitHub had no free Mac. The code was not tested, so it says nothing about the code.
2. `retry.yml` starts such jobs again, up to five attempts in total. By hand: `gh run rerun RUN --failed`.
3. Anything else is a real failure. It is never retried automatically, because that would hide a test that fails only sometimes. Read the log, find the cause, and add it to the table below.

To see what the retry would do with a run, without starting anything:

```bash
scripts/retry.sh RUN --look
```

One Mac does all of the macOS work in CI, one part after the other. That asks for fewer Macs and takes no longer than Windows does.

## Audit of 2026-12-30

Of 17 finished runs, 11 were red. A missing Mac touched 9 of them, and was the only cause in 5.

| Cause | Where | Kind | Fix |
|---|---|---|---|
| No free Mac within 15 minutes, 10 jobs | CI, Release, Threat list | GitHub | One Mac instead of two in CI, and `retry.yml` |
| Fields used only on macOS and Linux were unused code on Windows | CI, `e827d3d` | Lint | `752825c` |
| Windows reported a short program later than the test waited | CI, `752825c` | Test | The test waits up to 15 seconds, `daf4075` |
| With nobody at the screen, a blocked website was filed under the administrator, so whoever ran the guard never saw it | CI on Linux, `752825c` | Bug in Haltward | It belongs to whoever runs the guard, `daf4075` |
| Linux answers names ending in `.invalid` itself, so the practice website never reached Haltward and was not counted | Release on Linux, `daf4075` | Bug in Haltward | It is now `blocked.haltward.test`, `80518eb` |
| The throwaway signing key was written shortened | Release on Windows, `daf4075` | Test script | `80518eb` |
| The script looked for the program `false` and got the shell's own | Release on macOS and Linux, `80518eb` | Test script | `4980d8e` |
| macOS reported old files late, and the test counted them as new | CI, `80518eb` | Test. The cause is the likely one, not proven | `4980d8e` |
| Haltward gave up while another program was installing something, so the old version did not come back | Release on Linux, `4980d8e` | Bug in Haltward | It waits up to ten minutes for its turn, `327b0f9` |
| The first signing with the real certificate, on macOS 26, said "no identity found". The script never added its temporary keychain to the ones macOS searches | Release on macOS, the first `v0.1.0`. Nothing was published | Release script. The cause is the likely one: the old script works on macOS 27 | `scripts/release/macos.sh` adds it. It worked on macOS 27, and is untried on 26 |

GitHub also warned that the actions in use were made for an old version of Node. They were updated on the same day.

A second opinion from another AI model was asked for, but none was signed in on the owner's Mac. One agent did this audit alone.
