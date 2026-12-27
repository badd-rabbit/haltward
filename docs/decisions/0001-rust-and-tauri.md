# 0001: Rust service with a Tauri window

**Purpose:** why this approach. **Status:** accepted by the owner, 2026-12-27. **Related:** [architecture](../ARCHITECTURE.md)

- **Chosen:** Rust service and Tauri. Best fit for the custom motion and a later mobile version. Visuals need testing in each system's webview.
- **Pure Rust interface:** one language, but every animation is hand-built.
- **Native window per system:** most native feel, three interfaces to maintain.
