# Window and tray

**Purpose:** see what happened and decide, without the terminal. **Status:** built. Nobody has opened it on Windows yet. **Related:** [status](../STATUS.md), [design system](../DESIGN-SYSTEM.md), [architecture](../ARCHITECTURE.md), [quarantine](quarantine.md)

**Code:** `app/src` (screens), `app/src-tauri` (go-between). **Tests:** `app/src/App.test.tsx`, `app/src/ui/ui.test.tsx`, and in the files of `app/src-tauri/src`

| Part | What it does |
|---|---|
| Home | Says in one sentence whether the computer is guarded, and scans Downloads, a folder or files. Lists how many commands, websites, files and things to check were found on this computer, zeros included |
| Activity | What Haltward found and did, with filters. A blocked website can be trusted from here |
| Quarantine | Delete or restore locked-away files by holding a button |
| Guards | A switch for commands, files, links and the [terminal check](shell-addon.md), and one for updates. That one being off does not count as unguarded. Looks for a newer threat list |
| Settings | Look, menu bar icon, an update button, uninstaller |
| First run | Explains Haltward, installs the guard, helps with the macOS questions, offers the terminal check |
| Menu bar | A small gate: shut when everything is guarded, lifted when something is off or needs attention. Closing it does not stop the guard |

## How it behaves

- It asks the guard every three seconds while visible, and at once when something happens. When the guard stops, the window says so and recovers by itself.
- Turning a guard on or off, restoring a file and trusting a website open the system's own password question, or on Windows its question for permission. Only the installed command, which only an administrator can change, runs with that password. The first install is the exception: it runs the `haltward` built next to the window.
- The terminal check needs no password, because it changes only this person's own profile.
- Closing the password question changes nothing and shows no error.
- Hold buttons also work by holding Space or Enter. A screen reader or switch device can press twice within five seconds instead.
- A scan never moves or deletes anything. One that was stopped is never called clear.
- File names and commands are shown as plain text. Hidden characters, such as those that reverse a name, become dots.
- It opens no web pages and loads nothing from the internet.
- Installing adds `/Applications/Haltward.app` and starts the menu bar icon at sign-in. A second hidden copy ends itself.

## Work on it

`npm run dev` in `app` shows it in a browser with pretend data. Add `?scene=attention`, `off`, `absent`, `empty`, `loading` or `cancel`, `&look=dark`, or open `/?gallery` for the parts.

To use the real window with a test guard, set `HALTWARD_SOCKET` as described in [AGENTS](../../AGENTS.md). It then never asks for a password or touches the installed guard.

Look at every change in WebKit too, not only in a Chromium browser. An image without a fixed size once filled the whole page there.

## Limits

- On Windows it needs WebView2, which comes with Windows 11. The taskbar may hide the icon behind the small arrow. On Linux it needs WebKitGTK 4.1, which the package asks for.
- macOS before version 27 may lack built-in squircles, so they are drawn. That was tested by switching them off, not on an older Mac.
- Not tried yet: the password question on an installed copy, VoiceOver, and the menu bar menu.
