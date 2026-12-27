# 0003: Private folders on macOS

**Purpose:** how Haltward sees Downloads and Desktop on a Mac. **Status:** accepted by the owner, 2026-12-28. macOS only. **Related:** [service](../features/service.md), [platforms](../PLATFORMS.md), [threat model](../THREAT-MODEL.md)

macOS keeps Downloads and Desktop private, even from a root service. Seen on macOS 27.3:

- Full Disk Access for the service takes many confusing steps, and apps can no longer be dragged into the list.
- Permission for a single folder belongs to a signed-in person. A root service cannot be given it.
- A program in the person's account gets a plain question with an Allow button. A test app got both folders with two clicks.

**Decision, macOS only:** `Haltward.app` runs in each person's account, opens new files in these two folders and hands the open file to the service. The service still does all judging, quarantine and history. macOS checks permission when a file is opened, not when it is read.

**Windows and Linux keep the original design:** the background service has full access and watches every folder itself.

**Cost:** a program already running in the person's account can stop the helper or pretend to be it. The service starts it again, and no protection outside these two folders depends on it.
