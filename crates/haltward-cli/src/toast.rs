//! Notifications on Windows.

use crate::safe::safe;
use haltward_ipc::Event;
use tauri_winrt_notification::{Duration, Toast};

/// The installer tells Windows the name and picture that belong to this.
pub const APP: &str = "org.haltward.window";

pub fn show(event: &Event) {
    let toast = Toast::new(APP).title(&safe(&event.title)).text1(&safe(&event.body)).duration(Duration::Short);
    if let Err(error) = toast.show() {
        eprintln!("The notification could not be shown: {error}");
    }
}
