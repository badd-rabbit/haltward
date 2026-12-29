#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
//! The Haltward window. It runs with the person's own rights and judges nothing: the guard does that.

mod admin;
mod ask;
mod choices;
mod scan;
mod terminal;
mod tray;

use std::path::PathBuf;
use std::process::Command;
use tauri::{AppHandle, Manager, RunEvent, WebviewUrl, WebviewWindowBuilder, WindowEvent};

/// Lets development use a test guard. Then nothing here asks for a password or touches the real guard.
fn test_socket() -> Option<PathBuf> {
    std::env::var_os("HALTWARD_SOCKET").map(PathBuf::from)
}

/// Runs a command of Haltward. On Windows it would otherwise open a terminal window for a moment.
fn quiet(command: impl AsRef<std::ffi::OsStr>) -> Command {
    #[cfg(windows)]
    {
        const NO_WINDOW: u32 = 0x0800_0000;
        let mut command = Command::new(command);
        std::os::windows::process::CommandExt::creation_flags(&mut command, NO_WINDOW);
        command
    }
    #[cfg(not(windows))]
    Command::new(command)
}

/// Only macOS has a setting that keeps Haltward out of a folder.
#[cfg(not(target_os = "macos"))]
#[tauri::command]
fn open_privacy_settings() -> Result<(), ask::Fault> {
    Err(ask::Fault::failed("There is no such setting on this system."))
}

#[cfg(target_os = "macos")]
#[tauri::command]
fn open_privacy_settings() -> Result<(), ask::Fault> {
    open("x-apple.systempreferences:com.apple.preference.security?Privacy_FilesAndFolders")
}

/// Asks first, removes the package, and closes this window, because its program is gone.
#[cfg(target_os = "linux")]
#[tauri::command(async)]
fn open_uninstaller(app: AppHandle) -> Result<(), ask::Fault> {
    use tauri_plugin_dialog::{DialogExt, MessageDialogButtons};
    let sure = app
        .dialog()
        .message("Your computer will no longer be watched. Quarantined files are kept.")
        .title("Remove Haltward?")
        .buttons(MessageDialogButtons::OkCancelCustom("Remove".into(), "Cancel".into()))
        .blocking_show();
    if !sure {
        return Ok(());
    }
    match admin::admin(admin::Action::Uninstall) {
        Ok(_) => {
            app.dialog().message("Haltward was removed.").title("Haltward").blocking_show();
            app.exit(0);
            Ok(())
        }
        Err(fault) if fault.kind == ask::Kind::Cancelled => Ok(()),
        Err(fault) => Err(fault),
    }
}

/// The same as in the list of installed apps: a small window that asks and tells. It closes this one on the way.
#[cfg(windows)]
#[tauri::command]
fn open_uninstaller() -> Result<(), ask::Fault> {
    use std::os::windows::process::CommandExt;
    const OWN_WINDOW: u32 = 0x10;
    let command = admin::command(false).ok_or_else(|| ask::Fault::failed("Haltward is not installed."))?;
    let started = Command::new(command).args(["--uninstall", "--wait"]).creation_flags(OWN_WINDOW).spawn();
    started.map(drop).map_err(|error| ask::Fault::failed(error.to_string()))
}

#[cfg(target_os = "macos")]
#[tauri::command]
fn open_uninstaller() -> Result<(), ask::Fault> {
    let app = "/Applications/Uninstall Haltward.app";
    if !std::path::Path::new(app).exists() {
        return Err(ask::Fault::failed("The uninstaller is not in Applications, because Haltward is not installed."));
    }
    open(app)
}

#[cfg(target_os = "macos")]
fn open(what: &str) -> Result<(), ask::Fault> {
    let opened = Command::new("/usr/bin/open").arg(what).status();
    if opened.is_ok_and(|status| status.success()) {
        Ok(())
    } else {
        Err(ask::Fault::failed("That could not be opened."))
    }
}

/// Makes the window when it is first needed, so the menu bar icon alone stays light.
pub fn show_window(app: &AppHandle) {
    #[cfg(target_os = "macos")]
    let _ = app.set_activation_policy(tauri::ActivationPolicy::Regular);
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show().and_then(|()| window.unminimize()).and_then(|()| window.set_focus());
        return;
    }
    let window = WebviewWindowBuilder::new(app, "main", WebviewUrl::default())
        .title("Haltward")
        .inner_size(920.0, 660.0)
        .min_inner_size(640.0, 520.0)
        // Haltward's window shows its own pages and nothing else.
        .on_navigation(|url| {
            url.scheme() == "tauri" || matches!(url.host_str(), Some("localhost" | "tauri.localhost"))
        });
    #[cfg(target_os = "macos")]
    let window = window.title_bar_style(tauri::TitleBarStyle::Overlay).hidden_title(true);
    if let Err(error) = window.build() {
        eprintln!("The window could not be opened: {error}");
    }
}

/// Held until this copy ends. `None` when another copy holds it.
fn only_copy(app: &AppHandle) -> Option<std::fs::File> {
    let folder = choices::folder(app)?;
    std::fs::create_dir_all(&folder).ok()?;
    let file = std::fs::File::create(folder.join("window.lock")).ok()?;
    file.try_lock().ok().map(|()| file)
}

fn has_icon(app: &AppHandle) -> bool {
    app.try_state::<Option<std::fs::File>>().is_some_and(|lock| lock.is_some())
}

fn main() {
    let hidden = std::env::args().any(|arg| arg == "--hidden");
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(scan::Running::default())
        .invoke_handler(tauri::generate_handler![
            ask::ask,
            admin::admin,
            scan::scan,
            scan::stop_scan,
            choices::choices,
            choices::save_choices,
            terminal::terminal,
            terminal::set_terminal,
            open_privacy_settings,
            open_uninstaller,
        ])
        .setup(move |app| {
            let handle = app.handle();
            let choices = choices::load(handle);
            let lock = only_copy(handle);
            // Started at sign-in: stay away when the icon is unwanted or another copy already shows it.
            if hidden && (!choices.menu_bar || lock.is_none()) {
                handle.exit(0);
                return Ok(());
            }
            // Opened while another copy shows the icon: only show the window, and end with it.
            tray::add(handle, choices.menu_bar && lock.is_some())?;
            app.manage(lock);
            ask::watch(handle.clone());
            if hidden {
                #[cfg(target_os = "macos")]
                app.set_activation_policy(tauri::ActivationPolicy::Accessory);
            } else {
                show_window(handle);
            }
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("the window could not start");
    app.run(|app, event| match event {
        RunEvent::WindowEvent { event: WindowEvent::Destroyed, .. } => {
            scan::stop(app);
            #[cfg(target_os = "macos")]
            let _ = app.set_activation_policy(tauri::ActivationPolicy::Accessory);
        }
        // Closing the window leaves the menu bar icon, unless the person does not want one.
        RunEvent::ExitRequested { api, code: None, .. } if choices::load(app).menu_bar && has_icon(app) => {
            api.prevent_exit();
        }
        #[cfg(target_os = "macos")]
        RunEvent::Reopen { .. } => show_window(app),
        _ => {}
    });
}
