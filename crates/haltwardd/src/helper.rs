//! Runs in a person's own account, where macOS lets them allow Downloads and Desktop with one click.
//! It opens new files for the guard, and moves nothing unless the guard asks.

use crate::files::{Access, Folders, real};
use crate::handover::{FromHelper, Link, ToHelper};
use crate::quarantine::{open_file, open_folder};
use haltward_ipc::Request;
use rustix::fs::{AtFlags, XattrFlags};
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Seek, Write};
use std::os::macos::fs::MetadataExt as _;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const REPORT_EVERY: Duration = Duration::from_secs(1);
/// macOS only tells a program about a changed permission when it starts again.
const START_AGAIN: Duration = Duration::from_secs(60);
/// Reading a file that is only in iCloud would download it.
const ONLY_IN_CLOUD: u32 = 0x4000_0000;

/// Works until the guard goes away, which is an error, or until starting again could help, which is not.
pub fn help(socket: &Path, folders: Vec<PathBuf>) -> io::Result<()> {
    let mut stream = UnixStream::connect(socket)?;
    let mut hello = serde_json::to_vec(&Request::Helper)?;
    hello.push(b'\n');
    stream.write_all(&hello)?;
    let link = Link::new(stream);
    let (ToHelper::Fine, _) = link.receive()? else { return Err(io::ErrorKind::InvalidData.into()) };

    // Opening a folder makes macOS ask, and waits for the answer. Say so first, so `haltward status` can too.
    report(&link, &Access::default(), folders.clone())?;
    let mut folders = Folders::new(folders, None).map_err(io::Error::other)?;
    folders.look_at_folders();

    let started = Instant::now();
    let mut reported: Option<Instant> = None;
    loop {
        if reported.is_none_or(|when| when.elapsed() >= REPORT_EVERY) {
            reported = Some(Instant::now());
            if report(&link, folders.access(), vec![])? {
                folders.check_again();
            }
            if !folders.access().refused.is_empty() && started.elapsed() >= START_AGAIN {
                return Ok(());
            }
        }
        if let Some(path) = folders.next() {
            hand_over(&link, &path)?;
        }
    }
}

/// Returns true when everything should be checked again.
fn report(link: &Link, access: &Access, asking: Vec<PathBuf>) -> io::Result<bool> {
    link.send(&FromHelper::Folders { access: access.clone(), asking }, None)?;
    match link.receive()? {
        (ToHelper::CheckAgain, _) => Ok(true),
        (ToHelper::Restore { path, mode }, Some(file)) => {
            let error = put_back(&path, file, mode).err().map(|e| e.to_string());
            link.send(&FromHelper::Restored { error }, None)?;
            link.receive::<ToHelper>()?;
            Ok(false)
        }
        _ => Ok(false),
    }
}

fn hand_over(link: &Link, path: &Path) -> io::Result<()> {
    let open = || {
        let path = real(path)?;
        if fs::symlink_metadata(&path).ok()?.st_flags() & ONLY_IN_CLOUD != 0 {
            return None;
        }
        let file = open_file(&open_folder(path.parent()?).ok()?, path.file_name()?).ok()?;
        Some((path, file))
    };
    // Already gone, or not ours to open.
    let Some((path, file)) = open() else { return Ok(()) };
    link.send(&FromHelper::File { path: path.clone() }, Some(&file))?;
    if let (ToHelper::Remove, _) = link.receive()? {
        let error = remove(&path, &file).err().map(|e| e.to_string());
        link.send(&FromHelper::Removed { error }, None)?;
        link.receive::<ToHelper>()?;
    }
    Ok(())
}

/// Deletes the file only if it is still the one that was handed over.
fn remove(path: &Path, file: &File) -> io::Result<()> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(io::ErrorKind::NotFound.into());
    };
    let folder = open_folder(parent).map_err(io::Error::other)?;
    let (now, handed) = (rustix::fs::statat(&folder, name, AtFlags::SYMLINK_NOFOLLOW)?, rustix::fs::fstat(file)?);
    if (now.st_ino, now.st_dev) != (handed.st_ino, handed.st_dev) {
        return Err(io::Error::other("the file changed after it was checked"));
    }
    Ok(rustix::fs::unlinkat(&folder, name, AtFlags::empty())?)
}

/// Runs with the person's own rights, so it can never write where they could not. Never replaces a file.
fn put_back(path: &Path, mut file: File, mode: u32) -> io::Result<()> {
    if path
        .parent()
        .is_none_or(|parent| real(path).as_deref() != Some(&parent.join(path.file_name().unwrap_or_default())))
    {
        return Err(io::Error::other("its old folder is no longer there"));
    }
    let mut copy = OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).map_err(|error| {
        if error.kind() == io::ErrorKind::AlreadyExists {
            io::Error::other("another file is now in its old place")
        } else {
            error
        }
    })?;
    let mut write = |copy: &mut File| {
        file.rewind()?;
        io::copy(&mut file, copy)?;
        // The copy lost macOS's "downloaded from the internet" mark. Put one back, so macOS still asks before opening.
        rustix::fs::fsetxattr(&*copy, "com.apple.quarantine", b"0081;00000000;Haltward;", XattrFlags::empty())?;
        copy.set_permissions(Permissions::from_mode(mode & 0o777))?;
        copy.sync_all()
    };
    write(&mut copy).inspect_err(|_| {
        // Only ever remove what was just made here.
        let ours = copy.metadata().and_then(|made| Ok(made.ino() == fs::symlink_metadata(path)?.ino()));
        if ours.unwrap_or(false) {
            let _ = fs::remove_file(path);
        }
    })
}
