//! What a new version of Haltward consists of. Its signature decides whether the guard installs it, with
//! administrator rights and without asking, so nothing in it is used before the signature was checked.

use crate::{PackError, sign, signed};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

const NAME: &[u8; 8] = b"HWRELS01";
const PREFIX: &str = "haltward-";
const ENDING: &str = ".tar.gz";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Release {
    /// Such as `0.2.0`.
    pub version: String,
    pub archives: Vec<Archive>,
}

/// The programs for one system.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Archive {
    /// Such as `macos` or `linux-x64`.
    pub system: String,
    pub size: u64,
    pub sha256: String,
}

impl Release {
    /// Whether this is a later version than `current`. Never true for anything that is not three plain numbers.
    pub fn is_newer_than(&self, current: &str) -> bool {
        matches!((numbers(&self.version), numbers(current)), (Some(this), Some(current)) if this > current)
    }

    pub fn archive(&self, system: &str) -> Option<&Archive> {
        self.archives.iter().find(|archive| archive.system == system)
    }
}

fn numbers(version: &str) -> Option<[u32; 3]> {
    let parts: Vec<u32> = version.split('.').map(|part| part.parse().ok()).collect::<Option<_>>()?;
    parts.try_into().ok()
}

impl Archive {
    pub fn of(file: &Path) -> io::Result<Self> {
        let name = file.file_name().unwrap_or_default().to_string_lossy();
        let system = name.strip_prefix(PREFIX).and_then(|name| name.strip_suffix(ENDING));
        let system = system.ok_or_else(|| io::Error::other(format!("{name} is not {PREFIX}SYSTEM{ENDING}")))?;
        let (size, sha256) = measure(file)?;
        Ok(Self { system: system.into(), size, sha256 })
    }

    pub fn name(&self) -> String {
        format!("{PREFIX}{}{ENDING}", self.system)
    }

    pub fn fits(&self, file: &Path) -> io::Result<bool> {
        Ok(measure(file)? == (self.size, self.sha256.clone()))
    }
}

fn measure(file: &Path) -> io::Result<(u64, String)> {
    let (mut file, mut hash) = (File::open(file)?, Sha256::new());
    let (mut size, mut part) = (0, vec![0; 1 << 16]);
    loop {
        let read = file.read(&mut part)?;
        if read == 0 {
            break;
        }
        hash.update(&part[..read]);
        size += read as u64;
    }
    Ok((size, hash.finalize().iter().map(|byte| format!("{byte:02x}")).collect()))
}

pub fn open_release(bytes: &[u8], public_key: &[u8; 32]) -> Result<Release, PackError> {
    let release: Release = serde_json::from_slice(signed(NAME, bytes, public_key)?).map_err(|_| PackError::Damaged)?;
    // Both become part of a link or a message.
    let plain = |system: &str| system.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if numbers(&release.version).is_none() || !release.archives.iter().all(|archive| plain(&archive.system)) {
        return Err(PackError::Damaged);
    }
    Ok(release)
}

pub fn seal_release(release: &Release, secret_key: &[u8; 32]) -> io::Result<Vec<u8>> {
    Ok(sign(NAME, &serde_json::to_vec(release)?, secret_key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Pack, open, public_key, seal};

    fn release(version: &str, system: &str) -> Release {
        let archive = Archive { system: system.into(), size: 1, sha256: "ab".repeat(32) };
        Release { version: version.into(), archives: vec![archive] }
    }

    #[test]
    fn only_an_untouched_release_with_the_right_signature_opens() {
        let secret = [7; 32];
        let public = public_key(&secret);
        let good = release("0.2.0", "linux-x64");
        let sealed = seal_release(&good, &secret).unwrap();
        assert_eq!(open_release(&sealed, &public), Ok(good.clone()));
        assert_eq!(open_release(&seal_release(&good, &[8; 32]).unwrap(), &public), Err(PackError::BadSignature));
        for at in 0..sealed.len() {
            let mut changed = sealed.clone();
            changed[at] ^= 1;
            assert!(open_release(&changed, &public).is_err(), "byte {at}");
        }
        // A threat list signed with the same key is still not a release, and the other way round.
        let mut pack = seal(&Pack::default(), &secret).unwrap();
        assert!(open(&sealed, &public).is_err() && open_release(&pack, &public).is_err());
        pack[..8].copy_from_slice(NAME);
        assert_eq!(open_release(&pack, &public), Err(PackError::BadSignature));
        for bad in [release("0.2", "macos"), release("0.2.0-x", "macos"), release("0.2.0", "../macos")] {
            assert_eq!(open_release(&seal_release(&bad, &secret).unwrap(), &public), Err(PackError::Damaged));
        }
    }

    #[test]
    fn versions_are_compared_as_numbers() {
        for (new, current, newer) in [
            ("0.10.0", "0.9.9", true),
            ("1.0.0", "0.9.9", true),
            ("0.1.0", "0.1.0", false),
            ("0.1.0", "0.2.0", false),
            ("x", "0.1.0", false),
            ("9.0.0", "x", false),
        ] {
            assert_eq!(release(new, "macos").is_newer_than(current), newer, "{new} after {current}");
        }
    }

    #[test]
    fn archives_are_recognised_by_size_and_content() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("haltward-linux-x64.tar.gz");
        std::fs::write(&file, "programs").unwrap();
        let archive = Archive::of(&file).unwrap();
        assert_eq!((archive.system.as_str(), archive.size), ("linux-x64", 8));
        assert_eq!(archive.name(), "haltward-linux-x64.tar.gz");
        assert!(archive.fits(&file).unwrap());
        std::fs::write(&file, "Programs").unwrap();
        assert!(!archive.fits(&file).unwrap());
        assert!(Archive::of(&dir.path().join("other.zip")).is_err());
    }
}
