//! The threat pack: one signed file with everything Haltward recognises. New versions of Haltward itself come with
//! a signed file too, see `release.rs`.
//!
//! Layout: 8 bytes of name and version, a 64-byte Ed25519 signature, then the content, for a pack compressed JSON.
//! The signature is checked before anything else is read.

mod release;
pub use release::{Archive, Release, open_release, seal_release};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};

const NAME: &[u8; 8] = b"HWPACK01";
const START: usize = 8 + 64;
pub const MOST_PACKED: u64 = 64 * 1024 * 1024;
const MOST_UNPACKED: u64 = 256 * 1024 * 1024;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Pack {
    /// Seconds since 1970 when it was built. A pack never replaces one with a higher number.
    pub number: u64,
    /// Bad websites, one per line.
    pub sites: String,
    /// SHA-256 of known malware, one per line.
    pub fingerprints: String,
    pub rules: Vec<RuleFile>,
    /// Rules that match harmless files too often to be useful.
    pub muted: Vec<String>,
    pub sources: Vec<Source>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuleFile {
    pub name: String,
    pub text: String,
}

/// Credit, as each source's licence asks.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Source {
    pub name: String,
    pub link: String,
    pub licence: String,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum PackError {
    #[error("it is not a threat list")]
    NotAPack,
    #[error("it was not signed by Haltward")]
    BadSignature,
    #[error("it is damaged")]
    Damaged,
}

/// Reads a pack if it was signed with the matching key.
pub fn open(bytes: &[u8], public_key: &[u8; 32]) -> Result<Pack, PackError> {
    if bytes.len() as u64 > MOST_PACKED {
        return Err(PackError::NotAPack);
    }
    let packed = signed(NAME, bytes, public_key)?;
    let mut json = vec![];
    GzDecoder::new(packed).take(MOST_UNPACKED + 1).read_to_end(&mut json).map_err(|_| PackError::Damaged)?;
    if json.len() as u64 > MOST_UNPACKED {
        return Err(PackError::Damaged);
    }
    serde_json::from_slice(&json).map_err(|_| PackError::Damaged)
}

pub fn seal(pack: &Pack, secret_key: &[u8; 32]) -> std::io::Result<Vec<u8>> {
    let mut packed = GzEncoder::new(vec![], Compression::best());
    packed.write_all(&serde_json::to_vec(pack)?)?;
    Ok(sign(NAME, &packed.finish()?, secret_key))
}

/// The content, if the signature fits.
fn signed<'a>(name: &[u8; 8], bytes: &'a [u8], public_key: &[u8; 32]) -> Result<&'a [u8], PackError> {
    if bytes.len() < START || bytes[..8] != *name {
        return Err(PackError::NotAPack);
    }
    let key = VerifyingKey::from_bytes(public_key).map_err(|_| PackError::BadSignature)?;
    let signature = Signature::from_slice(&bytes[8..START]).map_err(|_| PackError::BadSignature)?;
    let content = &bytes[START..];
    key.verify_strict(&signed_part(name, content), &signature).map_err(|_| PackError::BadSignature)?;
    Ok(content)
}

fn sign(name: &[u8; 8], content: &[u8], secret_key: &[u8; 32]) -> Vec<u8> {
    let signature = SigningKey::from_bytes(secret_key).sign(&signed_part(name, content));
    [name, signature.to_bytes().as_slice(), content].concat()
}

pub fn public_key(secret_key: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(secret_key).verifying_key().to_bytes()
}

/// The name is signed too, so a signature made for another purpose never fits.
fn signed_part(name: &[u8; 8], content: &[u8]) -> Vec<u8> {
    [name, content].concat()
}

pub fn parse_key(hex: &str) -> Option<[u8; 32]> {
    let hex = hex.trim();
    if hex.len() != 64 || !hex.is_ascii() {
        return None;
    }
    let mut key = [0; 32];
    for (i, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_untouched_pack_with_the_right_signature_opens() {
        let secret = [7; 32];
        let public = public_key(&secret);
        let pack = Pack { number: 5, sites: "evil.test\n".into(), ..Pack::default() };
        let sealed = seal(&pack, &secret).unwrap();
        assert_eq!(open(&sealed, &public), Ok(pack.clone()));
        assert_eq!(open(&seal(&pack, &[8; 32]).unwrap(), &public), Err(PackError::BadSignature));
        for at in 0..sealed.len() {
            let mut changed = sealed.clone();
            changed[at] ^= 1;
            assert!(open(&changed, &public).is_err(), "byte {at}");
            assert!(open(&sealed[..at], &public).is_err(), "cut at {at}");
        }
    }

    #[test]
    fn keys_are_read_strictly() {
        assert_eq!(parse_key(&format!(" {}\n", "0a".repeat(32))), Some([10; 32]));
        for bad in ["", "0a", &"zz".repeat(32), &"é".repeat(32)] {
            assert_eq!(parse_key(bad), None);
        }
    }
}
