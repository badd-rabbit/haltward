//! The small gate in the menu bar.

use haltward_ipc::{GuardState, Response};
use std::sync::Mutex;
use tauri::image::Image;
use tauri::menu::{MenuBuilder, MenuItem, MenuItemBuilder};
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, Emitter, Manager, Wry};

const ID: &str = "gate";
const SHUT: &[u8] = include_bytes!("../icons/tray-shut.png");
const OPEN: &[u8] = include_bytes!("../icons/tray-open.png");

struct Line {
    item: MenuItem<Wry>,
    shown: Mutex<Option<(&'static str, bool)>>,
}

/// macOS colours the icon itself. Elsewhere the bar can be light or dark, so it gets a blue that shows on both.
fn picture(bytes: &[u8]) -> tauri::Result<Image<'static>> {
    let image = Image::from_bytes(bytes)?;
    let mut dots = image.rgba().to_vec();
    if cfg!(not(target_os = "macos")) {
        dots.as_chunks_mut::<4>().0.iter_mut().for_each(|dot| dot[..3].copy_from_slice(&[0x5B, 0x82, 0xF5]));
    }
    Ok(Image::new_owned(dots, image.width(), image.height()))
}

pub fn add(app: &AppHandle, visible: bool) -> tauri::Result<()> {
    let line = MenuItemBuilder::with_id("state", "Looking for the guard").enabled(false).build(app)?;
    let menu = MenuBuilder::new(app)
        .item(&line)
        .separator()
        .text("home", "Open Haltward")
        .text("scan", "Scan Downloads")
        .text("activity", "Activity")
        .separator()
        .text("quit", "Close this icon and keep guarding")
        .build()?;
    let tray = TrayIconBuilder::with_id(ID)
        .icon_templated(picture(OPEN)?)
        .tooltip("Haltward")
        .menu(&menu)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "quit" => app.exit(0),
            page @ ("home" | "scan" | "activity") => {
                let (app, page) = (app.clone(), page.to_string());
                // Windows freezes when a window is made while it waits for a click to be handled.
                std::thread::spawn(move || {
                    let is_new = app.get_webview_window("main").is_none();
                    crate::show_window(&app);
                    // A new page needs a moment before it listens.
                    if is_new {
                        std::thread::sleep(std::time::Duration::from_millis(1200));
                    }
                    let _ = app.emit("go", page);
                });
            }
            _ => {}
        })
        .build(app)?;
    tray.set_visible(visible)?;
    app.manage(Line { item: line, shown: Mutex::default() });
    Ok(())
}

pub fn set_visible(app: &AppHandle, visible: bool) {
    if let Some(tray) = app.tray_by_id(ID) {
        let _ = tray.set_visible(visible);
    }
}

/// `None` means that the guard does not answer.
pub fn show(app: &AppHandle, answer: Option<&Response>) {
    let now = words(answer);
    let line = app.state::<Line>();
    let mut shown = line.shown.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if *shown == Some(now) {
        return;
    }
    *shown = Some(now);
    let _ = line.item.set_text(now.0);
    if let (Some(tray), Ok(icon)) = (app.tray_by_id(ID), picture(if now.1 { SHUT } else { OPEN })) {
        let _ = tray.set_icon_templated(Some(icon));
        let _ = tray.set_tooltip(Some(now.0));
    }
}

/// What to say, and whether the gate is shut.
fn words(answer: Option<&Response>) -> (&'static str, bool) {
    let Some(Response::Status(status)) = answer else { return ("Haltward is not running", false) };
    let any = |state| status.guards.iter().any(|guard| guard.state == state);
    if any(GuardState::NeedsPermission) || any(GuardState::Failed) {
        ("Haltward needs your attention", false)
    } else if status.guards.iter().any(|guard| guard.state == GuardState::Off && guard.name != "Updates") {
        ("A guard is turned off", false)
    } else {
        ("Your computer is guarded", true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use haltward_ipc::{Guard, Status};

    #[test]
    fn the_gate_is_shut_only_when_everything_is_on() {
        let status = |state| {
            let guard = Guard { name: "Files".into(), state, detail: String::new() };
            let found = haltward_ipc::Found::default();
            Response::Status(Status { version: String::new(), since: 0, guards: vec![guard], found })
        };
        assert!(words(Some(&status(GuardState::On))).1);
        assert!(words(Some(&status(GuardState::Paused))).1);
        for state in [GuardState::Off, GuardState::Failed, GuardState::NeedsPermission] {
            assert!(!words(Some(&status(state))).1);
        }
        assert!(!words(None).1);
    }
}
