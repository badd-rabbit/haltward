//! What a person prefers about the window. Nothing here affects protection.

use crate::ask::Fault;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use tauri::{AppHandle, Manager};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Choices {
    look: Look,
    pub menu_bar: bool,
    welcomed: bool,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Look {
    #[default]
    System,
    Light,
    Dark,
}

impl Default for Choices {
    fn default() -> Self {
        Self { look: Look::System, menu_bar: true, welcomed: false }
    }
}

pub fn folder(app: &AppHandle) -> Option<PathBuf> {
    // A test copy must not change the real one's choices.
    match crate::test_socket() {
        Some(socket) => socket.parent().map(PathBuf::from),
        None => app.path().app_config_dir().ok(),
    }
}

fn file(app: &AppHandle) -> Option<PathBuf> {
    Some(folder(app)?.join("window.json"))
}

pub fn load(app: &AppHandle) -> Choices {
    file(app)
        .and_then(|file| fs::read(file).ok())
        .and_then(|text| serde_json::from_slice(&text).ok())
        .unwrap_or_default()
}

#[tauri::command]
pub fn choices(app: AppHandle) -> Choices {
    load(&app)
}

#[tauri::command]
pub fn save_choices(app: AppHandle, choices: Choices) -> Result<(), Fault> {
    let file = file(&app).ok_or_else(|| Fault::failed("There is no place to save this."))?;
    let failed = |error: std::io::Error| Fault::failed(error.to_string());
    if let Some(folder) = file.parent() {
        fs::create_dir_all(folder).map_err(failed)?;
    }
    let text = serde_json::to_vec_pretty(&choices).map_err(|error| Fault::failed(error.to_string()))?;
    fs::write(file, text).map_err(failed)?;
    crate::tray::set_visible(&app, choices.menu_bar && crate::has_icon(&app));
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.set_theme(match choices.look {
            Look::System => None,
            Look::Light => Some(tauri::Theme::Light),
            Look::Dark => Some(tauri::Theme::Dark),
        });
    }
    Ok(())
}
