//! The shell add-on: one line in a person's own profile that loads a script from `shell/`.
//! Never runs as root, because a profile could be a link to something only root may change.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

pub const SCRIPTS: [(&str, &str); 3] = [
    ("haltward.zsh", include_str!("../../../shell/haltward.zsh")),
    ("haltward.bash", include_str!("../../../shell/haltward.bash")),
    ("haltward.fish", include_str!("../../../shell/haltward.fish")),
];
const MARK: &str = "# Added by Haltward. \"haltward shell off\" removes it.";

struct Shell {
    name: &'static str,
    /// The one new terminal windows start.
    is_main: bool,
    /// Files that get the line. Empty when this shell is not used here.
    profiles: Vec<PathBuf>,
}

impl Shell {
    fn line(&self, scripts: &Path) -> String {
        let script = scripts.join(format!("haltward.{}", self.name)).to_string_lossy().replace('\'', r"'\''");
        match self.name {
            "fish" => format!("if test -r '{script}'; source '{script}'; end {MARK}"),
            _ => format!("if [ -r '{script}' ]; then . '{script}'; fi {MARK}"),
        }
    }

    fn is_on(&self) -> bool {
        !self.profiles.is_empty() && self.profiles.iter().all(|profile| has_line(profile))
    }
}

fn shells() -> Result<Vec<Shell>, String> {
    let home = std::env::home_dir().filter(|home| home.is_absolute()).ok_or("Your home folder was not found.")?;
    let main = std::env::var("SHELL").unwrap_or_default();
    let main = Path::new(&main).file_name().and_then(|name| name.to_str()).unwrap_or("zsh").to_string();
    Ok(["zsh", "bash", "fish"]
        .into_iter()
        .map(|name| {
            let is_main = name == main;
            let mut profiles = match name {
                "zsh" => vec![zsh_folder(&home).join(".zshrc")],
                "bash" => bash_profiles(&home),
                _ => {
                    let folder = std::env::var_os("XDG_CONFIG_HOME").map_or(home.join(".config"), PathBuf::from);
                    vec![folder.join("fish/conf.d/haltward.fish")]
                }
            };
            let is_used = match name {
                "fish" => profiles[0].ancestors().nth(2).is_some_and(Path::exists),
                _ => profiles.iter().any(|profile| profile.exists()),
            };
            if !is_main && !is_used {
                profiles.clear();
            }
            Shell { name, is_main, profiles }
        })
        .collect())
}

/// People can move their zsh settings in `.zshenv`. Only zsh itself knows, and the window does not inherit it.
fn zsh_folder(home: &Path) -> PathBuf {
    let set = std::env::var("ZDOTDIR").ok().or_else(|| {
        let output = Command::new("/bin/zsh").args(["-c", "print -rn -- $ZDOTDIR"]).output().ok()?;
        String::from_utf8(output.stdout).ok()
    });
    set.map(PathBuf::from).filter(|folder| folder.is_absolute()).unwrap_or_else(|| home.to_path_buf())
}

/// A sign-in bash reads only the first of three files. Terminal starts that kind, editors often the other.
fn bash_profiles(home: &Path) -> Vec<PathBuf> {
    let first =
        [".bash_profile", ".bash_login", ".profile"].map(|name| home.join(name)).into_iter().find(|p| p.exists());
    let mut profiles = vec![first.unwrap_or_else(|| home.join(".bash_profile"))];
    profiles.extend(Some(home.join(".bashrc")).filter(|file| file.exists()));
    profiles
}

/// The scripts next to the installed program.
fn scripts() -> Result<PathBuf, String> {
    let here = std::env::current_exe().and_then(|here| here.canonicalize()).map_err(|e| e.to_string())?;
    let folder = here.ancestors().nth(2).map(|contents| contents.join("Resources/shell"));
    folder.filter(|folder| folder.is_dir()).ok_or_else(|| "Install Haltward first, then try again.".into())
}

pub fn is_on() -> bool {
    shells().is_ok_and(|shells| shells.iter().any(|shell| shell.is_main && shell.is_on()))
}

pub fn status() -> Result<u8, String> {
    for shell in shells()?.iter().filter(|shell| !shell.profiles.is_empty()) {
        println!("{}: {}", shell.name, if shell.is_on() { "commands are checked before they run" } else { "off" });
    }
    Ok(u8::from(!is_on()))
}

pub fn on() -> Result<u8, String> {
    not_as_root()?;
    let (scripts, mut is_main_on) = (scripts()?, false);
    for shell in shells()?.iter().filter(|shell| !shell.profiles.is_empty()) {
        let line = shell.line(&scripts);
        let mut is_done = true;
        for profile in &shell.profiles {
            if let Err(error) = add(profile, &line) {
                is_done = false;
                println!("{}: not changed, because {} could not be written ({error}).", shell.name, profile.display());
                println!("  To add it yourself, put this line at its end:\n  {line}");
            }
        }
        if is_done {
            println!("{}: on.", shell.name);
        }
        is_main_on |= shell.is_main && is_done;
    }
    if !is_main_on {
        return Err("The shell your terminal starts is not covered.".into());
    }
    println!("New terminal windows check commands before they run.");
    Ok(0)
}

pub fn off() -> Result<u8, String> {
    not_as_root()?;
    let mut failed = false;
    for profile in shells()?.iter().flat_map(|shell| &shell.profiles) {
        if let Err(error) = take_out(profile) {
            failed = true;
            println!("{} could not be changed ({error}). Delete its line that ends with: {MARK}", profile.display());
        }
    }
    if failed {
        return Err("Some terminals still check commands.".into());
    }
    println!("New terminal windows no longer check commands before they run. The background guard still watches.");
    Ok(0)
}

fn not_as_root() -> Result<(), String> {
    if crate::install::is_root() {
        return Err("Run this without sudo. It changes only your own terminal.".into());
    }
    Ok(())
}

fn is_ours(line: &[u8]) -> bool {
    line.trim_ascii_end().ends_with(MARK.as_bytes())
}

fn has_line(profile: &Path) -> bool {
    fs::read(profile).is_ok_and(|text| text.split(|b| *b == b'\n').any(is_ours))
}

/// Adds to the end, so links, permissions and everything already there stay as they are.
fn add(profile: &Path, line: &str) -> io::Result<()> {
    if has_line(profile) {
        take_out(profile)?;
    }
    if let Some(folder) = profile.parent() {
        fs::create_dir_all(folder)?;
    }
    let ends_open = fs::read(profile).is_ok_and(|text| text.last().is_some_and(|last| *last != b'\n'));
    let mut file = OpenOptions::new().append(true).create(true).open(profile)?;
    file.write_all(format!("{}{line}\n", if ends_open { "\n" } else { "" }).as_bytes())
}

/// Writes a copy beside the real file and swaps it in, so a crash never leaves half a profile.
fn take_out(profile: &Path) -> io::Result<()> {
    if !has_line(profile) {
        return Ok(());
    }
    let real = profile.canonicalize()?;
    let text = fs::read(&real)?;
    let rest: Vec<u8> =
        text.split_inclusive(|b| *b == b'\n').filter(|line| !is_ours(line)).flatten().copied().collect();
    // Our own file, not theirs.
    if rest.is_empty() && profile.ends_with("conf.d/haltward.fish") {
        return fs::remove_file(profile);
    }
    // Someone who made it read-only wants it left alone.
    drop(OpenOptions::new().append(true).open(&real)?);
    let fresh = real.with_extension("haltward-new");
    let result = OpenOptions::new().write(true).create_new(true).open(&fresh).and_then(|mut file| {
        file.write_all(&rest)?;
        file.set_permissions(fs::metadata(&real)?.permissions())?;
        file.sync_all()?;
        fs::rename(&fresh, &real)
    });
    if result.is_err() {
        let _ = fs::remove_file(&fresh);
    }
    result
}
