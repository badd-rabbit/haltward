# Design system

**Purpose:** how Haltward looks, moves and speaks. **Status:** agreed, built in phase 5. **Related:** [interface](features/interface.md)

## Colour: 60-30-10

| Role | Light | Dark |
|---|---|---|
| 60% background | `#EFF3F6` | `#0F1520` |
| 30% sidebar, panels, text | `#1B2A41` | `#1D2838` |
| 10% actions, active state | `#2F5BEA` | `#7C9BFF` |

Red is only for real threats, always with an icon and words.

## Squircle

Every rounded corner uses one `Squircle` component: a superellipse with exponent 4, radius limited to half the short side. Use CSS `corner-shape` where supported and a drawn SVG path elsewhere. Shadow and focus ring sit on an outer layer so they are not clipped. Both work in the macOS 27 webview.

## Icon

An H drawn as a gate: two posts, and a cobalt bar that holds it shut. The uninstaller shows the bar lifted. The tile uses Apple's own icon shape and size. `swift scripts/make-icons.swift` draws both into `crates/haltward-cli/assets`.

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
