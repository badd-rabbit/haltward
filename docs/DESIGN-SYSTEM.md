# Design system

**Purpose:** how Haltward looks, moves and speaks. **Status:** built in `app/src/ui`. **Related:** [interface](features/interface.md)

## Colour: 60-30-10

| Role | Light | Dark |
|---|---|---|
| 60% background | `#EFF3F6` | `#0F1520` |
| 30% sidebar, panels, text | `#1B2A41` | `#1D2838` |
| 10% actions, active state | `#2F5BEA` | `#7C9BFF` |

Red is only for real threats, always with an icon and words.

Tests in `app/src/ui/ui.test.tsx` check the contrast of every pair of text and background.

## Type

Atkinson Hyperlegible Next for words, Mono for paths and commands. Both are bundled and made to be easy to read. Sentence case everywhere.

## Squircle

Every rounded corner uses one `Squircle` component: a superellipse with exponent 4, radius limited to half the short side. Use CSS `corner-shape` where supported and a drawn SVG path elsewhere. Shadow and focus ring sit on an outer layer so they are not clipped. Both work in the macOS 27 webview. Do not combine a drawn path with `border-radius`: the round corner wins.

Radii: 22 by default, 24 panels, 18 buttons and pills, 16 menu items.

## Icon

An H drawn as a gate: two posts, and a cobalt bar that holds it shut. The uninstaller shows the bar lifted. The window shows the same gate, large on Home and small in the menu bar: shut is guarded, tilted needs attention, open is off. The tile uses Apple's own icon shape and size. `swift scripts/make-icons.swift` draws them into `crates/haltward-cli/assets` and `app/src-tauri/icons`.

## Motion

| Name | Behaviour |
|---|---|
| Toggle squash | The knob stretches while moving and settles |
| Hold to confirm | Fills while held, cancels on release, works by keyboard |
| Tap pill glide | The active pill slides to the tapped item |
| Skeleton handoff | Placeholders match final sizes and fade into content |
| Button progress | The button shows real progress, then done or failed |
| Origin-aware menu | The menu grows from the control that opened it |
| Liquid button | "Trust this" fills with liquid. No heart icon |

With reduced motion on, use simple fades. Text meets WCAG AA. Everything works by keyboard.

## Words

Say what happened, what we did, what to do. No jargon, no blame, no exclamation marks.

> **We stopped a command that tried to steal your passwords.** It came from Terminal and was closed right away. Nothing else is needed.
