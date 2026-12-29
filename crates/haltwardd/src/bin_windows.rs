//! How Windows starts and stops the guard and its watchdog.

use haltwardd::{Config, Links, Stop, run};
use std::ffi::OsString;
use std::sync::OnceLock;
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle};
use windows_service::{define_windows_service, service_dispatcher};

/// Putting the DNS settings back takes a moment.
const PATIENCE: Duration = Duration::from_secs(15);

static ROLE: OnceLock<&str> = OnceLock::new();

define_windows_service!(entry, serve);

/// Returns when the service has ended, or at once if Windows did not start this program as a service.
pub fn start(role: &'static str) -> Result<(), String> {
    let _ = ROLE.set(role);
    service_dispatcher::start("", entry)
        .map_err(|_| "The Haltward service is started by the system. Use `haltward --install`.".into())
}

/// The list of arguments only repeats the name of the service.
fn serve(_: Vec<OsString>) {
    let role = ROLE.get().copied().unwrap_or_default();
    let (sender, asked) = channel();
    let on_control = move |control| match control {
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = sender.send(());
            ServiceControlHandlerResult::NoError
        }
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let Ok(handle) = service_control_handler::register("", on_control) else { return };
    tell(handle, ServiceState::Running, 0);
    let result = if role == "watchdog" { watch(handle, asked) } else { guard(handle, asked) };
    if let Err(error) = result {
        eprintln!("{error}");
        // Windows starts it again after an exit code other than 0.
        tell(handle, ServiceState::Stopped, 1);
    }
}

fn guard(handle: ServiceStatusHandle, asked: Receiver<()>) -> Result<(), String> {
    let done = move || tell(handle, ServiceState::Stopped, 0);
    let (sender, begin) = channel();
    std::thread::spawn(move || {
        if asked.recv().is_ok() {
            tell(handle, ServiceState::StopPending, 0);
            let _ = sender.send(());
        }
    });
    run(Config { stop: Some(Stop { asked: begin, done: Box::new(done) }), ..Config::installed() })
}

fn watch(handle: ServiceStatusHandle, asked: Receiver<()>) -> Result<(), String> {
    std::thread::spawn(move || {
        if asked.recv().is_ok() {
            tell(handle, ServiceState::Stopped, 0);
            std::process::exit(0);
        }
    });
    Links::installed().watch_over(&Config::installed().data)
}

fn tell(handle: ServiceStatusHandle, state: ServiceState, code: u32) {
    let running = state == ServiceState::Running;
    let _ = handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        },
        exit_code: ServiceExitCode::Win32(code),
        checkpoint: 0,
        wait_hint: if state == ServiceState::StopPending { PATIENCE } else { Duration::ZERO },
        process_id: None,
    });
}
