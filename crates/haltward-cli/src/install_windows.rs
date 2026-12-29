//! Installing and uninstalling on Windows.
//!
//! The person runs `haltward --install`. Windows asks them, and then a second, hidden copy does the work as an
//! administrator. Everything is under `C:\Program Files\Haltward`, where only administrators can change it.

use super::{Keep, ask_about_quarantine, copy, folder, offer_shell, remove, wait_until_running, write};
use crate::toast::APP;
use crate::{service, shell};
use haltward_ipc::{Client, Request, Response};
use haltward_platform::places::{program_data, program_files, tool, windows};
use haltward_platform::stop_running_from;
use std::ffi::OsString;
use std::fs;
use std::io::{self, BufRead, Write};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use windows_service::service::{
    Service, ServiceAccess, ServiceAction, ServiceActionType, ServiceDependency, ServiceErrorControl,
    ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState, ServiceType,
};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_EXPAND_SZ, REG_OPTION_VOLATILE, REG_SZ};
use winreg::{HKEY, RegKey, RegValue};

const GUARD: &str = "Haltward";
const WATCHDOG: &str = "HaltwardWatchdog";
/// Programs that people see. They run without rights, one for each person.
const NOTIFIER: &str = "haltward-notifier.exe";
const WINDOW: &str = "haltward-window.exe";
const PROGRAMS: [&str; 4] = ["haltward.exe", "haltwardd.exe", NOTIFIER, WINDOW];

const AT_SIGN_IN: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
const INSTALLED_APPS: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Haltward";
const NOTIFICATIONS: &str = r"SOFTWARE\Classes\AppUserModelId";
const SETTINGS: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";
/// What the hidden copy said. Everyone may read this, only an administrator can write it, and it is gone after a
/// restart.
const SAID: &str = r"SOFTWARE\Haltward";

const NO_WINDOW: u32 = 0x0800_0000;
/// The person closed the question of Windows. The Haltward window knows this number too.
const CLOSED: u8 = 126;

fn home() -> PathBuf {
    program_files().join("Haltward")
}

/// Where the installed command finds its threat list.
pub fn list() -> PathBuf {
    home().join("threats.pack")
}

fn data() -> PathBuf {
    haltwardd::Config::installed().data
}

fn menu_entry() -> PathBuf {
    program_data().join(r"Microsoft\Windows\Start Menu\Programs\Haltward.lnk")
}

/// Only an administrator may write here. Being in the right group is not enough, because Windows asks first.
pub fn is_root() -> bool {
    RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags("SOFTWARE", KEY_WRITE).is_ok()
}

/// Lets Windows ask the person, runs a hidden copy as an administrator and repeats what it said.
pub fn with_password(args: &[&str]) -> Result<u8, String> {
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |now| now.as_nanos());
    let number = format!("{}-{now}", std::process::id());
    let status = runas::Command::new(me).arg("--tell").arg(&number).args(args).show(false).status();
    let code = status.map_err(|e| e.to_string())?.code().unwrap_or(-1);
    if code == -1 {
        eprintln!("Nothing was changed, because Windows did not get your permission.");
        return Ok(CLOSED);
    }
    let said: Option<String> = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(SAID, KEY_READ)
        .and_then(|key| key.get_value(&number))
        .ok();
    let said = said.unwrap_or_default();
    match said.trim() {
        "" => {}
        said if code == 0 => println!("{said}"),
        said => eprintln!("{said}"),
    }
    Ok(u8::try_from(code).unwrap_or(2))
}

/// The hidden copy: runs the real command and leaves its words for the one that asked. Nothing for any other command.
pub fn tell() -> Option<u8> {
    let mut args = std::env::args_os().skip(1);
    if args.next()? != "--tell" {
        return None;
    }
    let number = args.next()?.into_string().ok()?;
    let me = std::env::current_exe().ok()?;
    let output = Command::new(me).args(args).env(HIDDEN, "1").stdin(Stdio::null()).creation_flags(NO_WINDOW).output();
    let (code, said) = match output {
        Ok(output) => {
            let said = [output.stdout, output.stderr].map(|text| String::from_utf8_lossy(&text).trim().to_string());
            (output.status.code().and_then(|code| u8::try_from(code).ok()).unwrap_or(2), said.join("\n"))
        }
        Err(error) => (2, error.to_string()),
    };
    let machine = RegKey::predef(HKEY_LOCAL_MACHINE);
    let _ = machine.delete_subkey_all(SAID);
    let _ = machine
        .create_subkey_with_options_flags(SAID, REG_OPTION_VOLATILE, KEY_WRITE)
        .and_then(|(key, _)| key.set_value(&number, &said.trim()));
    Some(code)
}

/// The list of installed apps opens a window that would close before anyone could read it.
pub fn wait(result: &Result<u8, String>) {
    if let Err(message) = result {
        eprintln!("{message}");
    }
    print!("\nPress Enter to close this window.");
    let _ = io::stdout().flush();
    let _ = io::stdin().lock().read_line(&mut String::new());
}

/// Copies the programs to `home`. The ones people see are either ended, or go on as they are until the next sign-in.
fn lay_out(home: &Path, may_end: bool) -> io::Result<()> {
    let here = std::env::current_exe()?;
    let find = |name: &str| here.with_file_name(name);
    for needed in ["haltwardd.exe", NOTIFIER] {
        if !find(needed).is_file() {
            return Err(io::Error::other(format!("{} is missing. Build it first", find(needed).display())));
        }
    }
    folder(&home.join("shell"))?;
    for program in PROGRAMS {
        make_room(&home.join(program), may_end || program == "haltwardd.exe")?;
        let from = if program == "haltward.exe" { here.clone() } else { find(program) };
        if from.is_file() {
            copy(&from, &home.join(program), 0)?;
        }
    }
    if !find(WINDOW).is_file() {
        println!("The Haltward window is not built yet, so only the guard and the terminal command are here.");
    }
    // Everything still works without the list, just with fewer things to recognise.
    remove(&home.join("threats.pack"))?;
    if find("threats.pack").is_file() {
        copy(&find("threats.pack"), &home.join("threats.pack"), 0)?;
    } else {
        println!("The threat list is not included here. Haltward downloads it when it can.");
    }
    for (name, script) in shell::SCRIPTS {
        write(&home.join("shell").join(name), script, 0)?;
    }
    write(&home.join("haltward.ico"), include_bytes!("../assets/haltward.ico"), 0)?;
    write(&home.join("haltward.png"), include_bytes!("../assets/haltward.png"), 0)
}

/// Deletes a program. Windows does not delete one that is running, but it can be moved out of the way.
fn make_room(program: &Path, may_end: bool) -> io::Result<()> {
    if remove(program).is_ok() {
        return Ok(());
    }
    if may_end {
        stop_running_from(program);
        for _ in 0..10 {
            if remove(program).is_ok() {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    let name = program.file_stem().unwrap_or_default().to_string_lossy();
    let aside = windows().join("Temp").join(format!("{name}-{}.old", std::process::id()));
    fs::rename(program, &aside)?;
    // It can go once this program and the one that asked have ended. Windows also empties this folder at times.
    let wait = format!(
        "for /l %i in (1,1,60) do @if exist \"{0}\" (del /f /q \"{0}\" & ping -n 2 127.0.0.1)",
        aside.display()
    );
    let _ = Command::new(tool("cmd.exe"))
        .raw_arg(format!("/d /c \"{wait}\""))
        .current_dir(windows())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(NO_WINDOW)
        .spawn();
    Ok(())
}

/// For tests: writes or removes the files under `root` without starting or registering anything.
pub fn stage(root: &Path, remove_again: Option<Keep>) -> Result<u8, String> {
    match remove_again {
        None => lay_out(root, true),
        Some(_) => remove(root),
    }
    .map_err(|e| e.to_string())?;
    Ok(0)
}

/// Nobody is asked and nothing disappears from the screen. Only Explorer could start the notifications again with
/// the rights of the person, and from here it cannot be reached.
pub fn put_in_place() -> Result<(), String> {
    set_up(false)
}

/// The programs lie side by side, as in a download, so its own installer can put it back.
pub fn keep_copy(to: &Path) -> io::Result<()> {
    folder(to)?;
    for file in fs::read_dir(home())?.flatten().filter(|file| file.path().is_file()) {
        copy(&file.path(), &to.join(file.file_name()), 0)?;
    }
    Ok(())
}

pub fn install() -> Result<u8, String> {
    if std::env::current_exe().is_ok_and(|here| here.starts_with(home())) {
        return Err("Haltward is already installed. To install another version, run that version.".into());
    }
    if is_root() {
        set_up(true).inspect_err(|_| drop(take_down(Keep::Keep)))?;
        println!(
            "Haltward is installed and running.\nTo remove it, open Settings > Apps or use `haltward --uninstall`.\n"
        );
    } else {
        println!("Haltward needs your permission to install a background guard.");
        let code = with_password(&["--install"])?;
        if code != 0 {
            return Ok(code);
        }
        println!();
    }
    if is_hidden() {
        return Ok(0);
    }
    // Explorer starts it with the rights of the person, also when this copy has more.
    let _ = Command::new(windows().join("explorer.exe")).arg(home().join(NOTIFIER)).status();
    let _ = service::status();
    offer_shell(&home().join("haltward.exe"));
    println!("\nOpen a new terminal window to use the `haltward` command.");
    Ok(0)
}

/// True in the copy that runs as an administrator for another one.
fn is_hidden() -> bool {
    std::env::var_os(HIDDEN).is_some()
}

const HIDDEN: &str = "HALTWARD_HIDDEN";

fn set_up(may_end: bool) -> Result<(), String> {
    let failed = |what: &str| {
        let what = what.to_string();
        move |error: String| format!("Haltward was not installed. {what}: {error}")
    };
    halt_guard().map_err(failed("The guard that was here before did not stop"))?;
    lay_out(&home(), may_end).map_err(|e| failed("Its files could not be written")(e.to_string()))?;
    register(HKEY_LOCAL_MACHINE).map_err(|e| failed("Windows did not accept it")(e.to_string()))?;
    change_path(|path| with_entry(path, &home().to_string_lossy()));
    greet();
    start_guard().map_err(|e| failed("Its services could not be started")(describe(&e)))?;
    wait_until_running().map_err(failed("It did not start"))
}

pub fn uninstall(choice: Option<Keep>) -> Result<u8, String> {
    if !home().join("haltwardd.exe").exists() {
        return Err("Haltward is not installed.".into());
    }
    if is_root() {
        let held = fs::read_dir(data().join("quarantine")).map_or(0, Iterator::count);
        let keep = choice.unwrap_or_else(|| if held == 0 { Keep::Delete } else { ask_about_quarantine(held) });
        take_down(if held == 0 { Keep::Delete } else { keep })?;
        println!("Haltward was removed.");
        if keep == Keep::Keep && held > 0 {
            println!("Quarantined files are still in {}.", data().join("quarantine").display());
        }
    } else {
        // The hidden copy cannot ask, so ask here.
        let held = match Client::connect(&service::socket()).and_then(|mut guard| guard.ask(&Request::Quarantine)) {
            Ok(Response::Quarantine(files)) => files.len(),
            _ => 0,
        };
        let keep = choice.unwrap_or_else(|| if held == 0 { Keep::Keep } else { ask_about_quarantine(held) });
        println!("Haltward needs your permission to remove its background guard.");
        let word = if keep == Keep::Delete { "delete" } else { "keep" };
        let code = with_password(&["--uninstall", "--quarantine", word])?;
        if code != 0 {
            return Ok(code);
        }
    }
    if !is_hidden() {
        shell::forget();
    }
    Ok(0)
}

/// Undoes everything, in an order that never leaves anyone without internet.
fn take_down(keep: Keep) -> Result<(), String> {
    let home = home();
    halt_guard().map_err(|why| {
        let _ = start_guard();
        format!("Haltward was not removed. {why}")
    })?;
    delete_services().map_err(|e| format!("Haltward was not removed completely: {}", describe(&e)))?;
    forget(HKEY_LOCAL_MACHINE);
    change_path(|path| without_entry(path, &home.to_string_lossy()));
    let _ = remove(&menu_entry());
    let mut result = Ok(());
    for program in PROGRAMS {
        // The person may have asked with the installed command, which is still waiting for this.
        result = result.and(make_room(&home.join(program), program != "haltward.exe"));
    }
    for left in ["shell", "threats.pack", "haltward.ico", "haltward.png"] {
        result = result.and(remove(&home.join(left)));
    }
    if keep == Keep::Delete {
        result = result.and(remove(&data()));
    } else {
        for entry in fs::read_dir(data()).into_iter().flatten().flatten() {
            if entry.file_name() != "quarantine" {
                result = result.and(remove(&entry.path()));
            }
        }
    }
    if keep == Keep::Delete {
        result = result.and(remove(&home));
    }
    announce(&[]);
    result.map_err(|e| format!("Haltward is off, but some files in {} are still there: {e}", home.display()))
}

/// Stops both services. Fails, with everything still in place, if the DNS settings could not be restored.
fn halt_guard() -> Result<(), String> {
    let installed = home().join("haltwardd.exe");
    stop_service(GUARD).map_err(|e| format!("Its service did not stop: {}", describe(&e)))?;
    if installed.is_file() {
        // The installed one can be a new version that does not work, so fall back to the one next to this program.
        let beside = std::env::current_exe().unwrap_or_default().with_file_name("haltwardd.exe");
        let restored = [installed, beside].iter().any(|guard| {
            let done = Command::new(guard).arg("restore-dns").creation_flags(NO_WINDOW).status();
            done.is_ok_and(|status| status.success())
        });
        if !restored {
            return Err("Your DNS settings are not back yet. Try again in a moment.".into());
        }
    }
    stop_service(WATCHDOG).map_err(|e| format!("Its watchdog did not stop: {}", describe(&e)))
}

fn describe(error: &windows_service::Error) -> String {
    match error {
        windows_service::Error::Winapi(error) => error.to_string(),
        error => error.to_string(),
    }
}

fn is_missing(error: &windows_service::Error) -> bool {
    const NO_SUCH_SERVICE: i32 = 1060;
    matches!(error, windows_service::Error::Winapi(error) if error.raw_os_error() == Some(NO_SUCH_SERVICE))
}

fn manager() -> windows_service::Result<ServiceManager> {
    ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)
}

fn find_service(name: &str) -> windows_service::Result<Option<Service>> {
    match manager()?.open_service(name, ServiceAccess::ALL_ACCESS) {
        Ok(service) => Ok(Some(service)),
        Err(error) if is_missing(&error) => Ok(None),
        Err(error) => Err(error),
    }
}

fn stop_service(name: &str) -> windows_service::Result<()> {
    let Some(service) = find_service(name)? else { return Ok(()) };
    let started = Instant::now();
    loop {
        match service.query_status()?.current_state {
            ServiceState::Stopped => return Ok(()),
            ServiceState::Running => drop(service.stop()),
            _ => {}
        }
        if started.elapsed() > Duration::from_secs(25) {
            let error = io::Error::new(io::ErrorKind::TimedOut, "it took too long");
            return Err(windows_service::Error::Winapi(error));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn delete_services() -> windows_service::Result<()> {
    for name in [GUARD, WATCHDOG] {
        if let Some(service) = find_service(name)? {
            service.delete()?;
        }
    }
    Ok(())
}

/// The watchdog first, so the internet settings are never changed without it.
fn start_guard() -> windows_service::Result<()> {
    let watchdog = put_service(
        WATCHDOG,
        "Haltward watchdog",
        "Restores the internet settings if the Haltward guard fails.",
        &["watchdog"],
        vec![],
    )?;
    let guard = put_service(
        GUARD,
        "Haltward",
        "Watches for malicious files, links and commands.",
        &[],
        vec![ServiceDependency::Service(WATCHDOG.into())],
    )?;
    for service in [watchdog, guard] {
        if service.query_status()?.current_state != ServiceState::Running {
            service.start::<OsString>(&[])?;
        }
    }
    Ok(())
}

fn put_service(
    name: &str,
    title: &str,
    description: &str,
    arguments: &[&str],
    dependencies: Vec<ServiceDependency>,
) -> windows_service::Result<Service> {
    /// Removed a moment ago, but another program still looks at it.
    const GOING: i32 = 1072;
    let info = ServiceInfo {
        name: name.into(),
        display_name: title.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: home().join("haltwardd.exe"),
        launch_arguments: arguments.iter().map(Into::into).collect(),
        dependencies,
        // Windows itself.
        account_name: None,
        account_password: None,
    };
    let started = Instant::now();
    let service = loop {
        let result = match find_service(name)? {
            Some(service) => service.change_config(&info).map(|()| service),
            None => manager()?.create_service(&info, ServiceAccess::ALL_ACCESS),
        };
        match result {
            Err(windows_service::Error::Winapi(error))
                if error.raw_os_error() == Some(GOING) && started.elapsed() < Duration::from_secs(10) =>
            {
                std::thread::sleep(Duration::from_millis(200));
            }
            result => break result?,
        }
    };
    service.set_description(description)?;
    let again = ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(1) };
    service.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(60)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![again; 3]),
    })?;
    // Also when it ends with an error instead of crashing.
    service.set_failure_actions_on_non_crash_failures(true)?;
    Ok(service)
}

/// Tells Windows what to start at sign-in, how to remove Haltward, and what its notifications look like.
fn register(root: HKEY) -> io::Result<()> {
    let (root, home) = (RegKey::predef(root), home());
    let quoted = |name: &str, options: &str| format!("\"{}\"{options}", home.join(name).display());
    let (start, _) = root.create_subkey(AT_SIGN_IN)?;
    start.set_value("Haltward notifications", &quoted(NOTIFIER, ""))?;
    if home.join(WINDOW).is_file() {
        start.set_value("Haltward", &quoted(WINDOW, " --hidden"))?;
    }
    let (app, _) = root.create_subkey(INSTALLED_APPS)?;
    app.set_value("DisplayName", &"Haltward")?;
    app.set_value("DisplayVersion", &env!("CARGO_PKG_VERSION"))?;
    app.set_value("Publisher", &"The Haltward project")?;
    app.set_value("URLInfoAbout", &"https://github.com/badd-rabbit/haltward")?;
    app.set_value("DisplayIcon", &home.join("haltward.ico").to_string_lossy().as_ref())?;
    app.set_value("InstallLocation", &home.to_string_lossy().as_ref())?;
    app.set_value("UninstallString", &quoted("haltward.exe", " --uninstall --wait"))?;
    app.set_value("QuietUninstallString", &quoted("haltward.exe", " --uninstall --quarantine keep"))?;
    app.set_value("EstimatedSize", &size(&home))?;
    app.set_value("NoModify", &1u32)?;
    app.set_value("NoRepair", &1u32)?;
    let (notifications, _) = root.create_subkey(format!(r"{NOTIFICATIONS}\{APP}"))?;
    notifications.set_value("DisplayName", &"Haltward")?;
    notifications.set_value("IconUri", &home.join("haltward.png").to_string_lossy().as_ref())
}

fn forget(root: HKEY) {
    let root = RegKey::predef(root);
    if let Ok(start) = root.open_subkey_with_flags(AT_SIGN_IN, KEY_WRITE) {
        let _ = start.delete_value("Haltward notifications");
        let _ = start.delete_value("Haltward");
    }
    let _ = root.delete_subkey_all(INSTALLED_APPS);
    let _ = root.delete_subkey_all(format!(r"{NOTIFICATIONS}\{APP}"));
}

/// In kilobytes, without the data.
fn size(home: &Path) -> u32 {
    let files = fs::read_dir(home).into_iter().flatten().flatten();
    let bytes: u64 = files.filter_map(|file| file.metadata().ok()).filter(fs::Metadata::is_file).map(|f| f.len()).sum();
    u32::try_from(bytes / 1024).unwrap_or(u32::MAX)
}

/// Changes the list of folders where terminals look for commands. Leaves it alone if it is not what it should be.
fn change_path(change: impl Fn(&str) -> Option<String>) {
    let changed = || {
        let key = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(SETTINGS, KEY_READ | KEY_WRITE).ok()?;
        let old = key.get_raw_value("Path").ok()?;
        let path = plain(&old)?;
        let new = change(&path)?;
        let bytes: Vec<u8> = new.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
        key.set_raw_value("Path", &RegValue { bytes: bytes.into(), vtype: old.vtype }).ok()
    };
    let _ = changed();
}

fn plain(value: &RegValue) -> Option<String> {
    if !(value.vtype == REG_EXPAND_SZ || value.vtype == REG_SZ) || value.bytes.len() % 2 != 0 {
        return None;
    }
    let units: Vec<u16> = value.bytes.as_chunks().0.iter().map(|pair| u16::from_le_bytes(*pair)).collect();
    let text = String::from_utf16(&units).ok()?;
    let text = text.trim_end_matches('\0');
    (!text.is_empty() && !text.contains('\0')).then(|| text.into())
}

fn is_entry(entry: &str, folder: &str) -> bool {
    entry.trim().trim_matches('"').trim_end_matches('\\').eq_ignore_ascii_case(folder)
}

/// Nothing if there is nothing to change.
fn with_entry(path: &str, folder: &str) -> Option<String> {
    if path.split(';').any(|entry| is_entry(entry, folder)) {
        return None;
    }
    Some(format!("{}{}{folder}", path, if path.ends_with(';') { "" } else { ";" }))
}

fn without_entry(path: &str, folder: &str) -> Option<String> {
    let rest: Vec<&str> = path.split(';').filter(|entry| !is_entry(entry, folder)).collect();
    let rest = rest.join(";");
    (rest != path && !rest.is_empty()).then_some(rest)
}

/// Puts the window in the Start menu, if it is there.
fn greet() {
    let window = home().join(WINDOW);
    if window.is_file() {
        announce(&[("HALTWARD_LINK", &menu_entry()), ("HALTWARD_WINDOW", &window)]);
    } else {
        announce(&[]);
    }
}

/// Tells open programs that the list of command folders changed, which PowerShell does whenever it changes any
/// setting for the whole computer. Only PowerShell can write a Start menu entry without unsafe code. Paths travel
/// beside the script, so they cannot become part of it. None of this is needed for protection.
fn announce(link: &[(&str, &PathBuf)]) {
    const SCRIPT: &str = "if ($env:HALTWARD_LINK) { \
        $link = (New-Object -ComObject WScript.Shell).CreateShortcut($env:HALTWARD_LINK); \
        $link.TargetPath = $env:HALTWARD_WINDOW; \
        $link.Description = 'See what is guarding this computer'; $link.Save() }; \
        [Environment]::SetEnvironmentVariable('HALTWARD_NEWS', $null, 'Machine')";
    let shell = tool(r"WindowsPowerShell\v1.0\powershell.exe");
    let mut command = Command::new(shell);
    command.args(["-NoProfile", "-NonInteractive", "-Command", SCRIPT]).env_remove("HALTWARD_LINK");
    let _ = command.envs(link.iter().copied()).creation_flags(NO_WINDOW).output();
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOME: &str = r"C:\Program Files\Haltward";

    #[test]
    fn the_list_of_command_folders_keeps_everything_else() {
        let path = r"%SystemRoot%\system32;C:\Program Files\Git\cmd";
        let with = with_entry(path, HOME).unwrap();
        assert_eq!(with, format!("{path};{HOME}"));
        assert_eq!(with_entry(&with, HOME), None);
        assert_eq!(with_entry(&format!("{path};c:\\program files\\haltward\\"), HOME), None);
        assert_eq!(without_entry(&with, HOME).as_deref(), Some(path));
        assert_eq!(without_entry(path, HOME), None);
        // An empty end, as many installers leave it, is kept.
        assert_eq!(with_entry("a;", HOME).unwrap(), format!("a;{HOME}"));
        assert_eq!(without_entry(HOME, HOME), None, "never leave an empty list");
    }

    #[test]
    fn only_plain_text_counts_as_a_list_of_folders() {
        let value = |bytes: &[u8], vtype| RegValue { bytes: bytes.to_vec().into(), vtype };
        let text: Vec<u8> = "a;b\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(plain(&value(&text, REG_EXPAND_SZ)).as_deref(), Some("a;b"));
        assert_eq!(plain(&value(&text, winreg::enums::REG_MULTI_SZ)), None);
        assert_eq!(plain(&value(&text[1..], REG_SZ)), None);
        assert_eq!(plain(&value(&[0, 0xD8, 0, 0], REG_SZ)), None, "damaged text must stay as it is");
    }

    #[test]
    fn a_running_program_can_be_moved_out_of_the_way() {
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join("harmless.exe");
        fs::copy(tool("PING.EXE"), &program).unwrap();
        let mut running = Command::new(&program).args(["-n", "20", "127.0.0.1"]).stdout(Stdio::null()).spawn().unwrap();
        std::thread::sleep(Duration::from_millis(300));
        if is_root() {
            make_room(&program, false).unwrap();
            assert!(!program.exists());
            assert!(running.try_wait().unwrap().is_none(), "it should have been left running");
        }
        running.kill().unwrap();
        running.wait().unwrap();
        let aside = windows().join("Temp").join(format!("harmless-{}.old", std::process::id()));
        let started = Instant::now();
        while aside.exists() {
            assert!(started.elapsed() < Duration::from_secs(10), "it was never deleted");
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}
