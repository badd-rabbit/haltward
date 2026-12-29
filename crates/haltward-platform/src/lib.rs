//! Everything that differs between operating systems lives here.

#[cfg(target_os = "linux")]
#[path = "dns_linux.rs"]
mod dns;
#[cfg(target_os = "macos")]
#[path = "dns_macos.rs"]
mod dns;
#[cfg(windows)]
#[path = "dns_windows.rs"]
mod dns;
#[cfg(windows)]
mod people;
#[cfg(windows)]
pub mod places;
mod process;
#[cfg(windows)]
mod starts;
mod stop;
#[cfg(windows)]
mod stop_windows;

#[cfg(any(target_os = "macos", target_os = "linux", windows))]
pub use dns::SystemNetwork;
#[cfg(windows)]
pub use people::{person_at_the_screen, person_running};
pub use process::{ProcessEvent, ProcessWatcher, WatchError};
pub use stop::StopError;
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub use stop::stop;
#[cfg(windows)]
pub use stop_windows::{stop, stop_running_from};
