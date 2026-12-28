use std::collections::HashSet;
use std::hash::{BuildHasher, RandomState};

/// SHA-256 fingerprints of known malware, one hex value per line.
#[derive(Clone, Debug, Default)]
pub struct HashList {
    all: HashSet<[u8; 32]>,
    starts: HashSet<u64>,
}

impl HashList {
    /// Ignores blank lines, `#` comments and anything that is not a full SHA-256.
    pub fn parse(text: &str) -> Self {
        let all: HashSet<_> = entries(text).filter_map(parse_sha256).collect();
        Self { starts: all.iter().map(start_of).collect(), all }
    }

    pub fn len(&self) -> usize {
        self.all.len()
    }

    pub fn is_empty(&self) -> bool {
        self.all.is_empty()
    }

    pub fn contains(&self, hash: &[u8; 32]) -> bool {
        self.all.contains(hash)
    }

    /// Whether a fingerprint with this start is listed. A yes can be a coincidence, a no is certain.
    pub(crate) fn may_contain(&self, start: u64) -> bool {
        self.starts.contains(&start)
    }
}

pub(crate) fn start_of(hash: &[u8; 32]) -> u64 {
    u64::from_le_bytes(std::array::from_fn(|at| hash[at]))
}

/// Known bad domains. Blocking a domain also blocks everything beneath it.
///
/// Keeps a 64-bit number per name instead of the name, which takes a tenth of the memory. The numbers use
/// a secret chosen at start, so nobody can craft a name that collides with another.
#[derive(Clone, Debug, Default)]
pub struct DomainList {
    names: HashSet<u64>,
    secret: RandomState,
}

impl DomainList {
    /// Accepts one domain per line. Single labels such as `com` are ignored, so a bad list cannot block everything.
    pub fn parse(text: &str) -> Self {
        let secret = RandomState::new();
        let names = entries(text)
            .map(normalize)
            .filter(|d| d.contains('.') && d.split('.').all(|l| !l.is_empty()))
            .map(|d| secret.hash_one(d.as_str()))
            .collect();
        Self { names, secret }
    }

    pub fn len(&self) -> usize {
        self.names.len()
    }

    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    pub fn blocks(&self, domain: &str) -> bool {
        let domain = normalize(domain);
        let mut rest = domain.as_str();
        loop {
            if self.names.contains(&self.secret.hash_one(rest)) {
                return true;
            }
            match rest.split_once('.') {
                Some((_, parent)) => rest = parent,
                None => return false,
            }
        }
    }
}

fn entries(text: &str) -> impl Iterator<Item = &str> {
    text.lines().map(|line| line.split('#').next().unwrap_or_default().trim()).filter(|line| !line.is_empty())
}

fn normalize(domain: &str) -> String {
    domain.strip_suffix('.').unwrap_or(domain).to_ascii_lowercase()
}

fn parse_sha256(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || !text.is_ascii() {
        return None;
    }
    let mut hash = [0; 32];
    for (i, byte) in hash.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_domain_blocks_itself_and_its_children_only() {
        let list = DomainList::parse("# feed\nevil.test\n\ncom\n.\nBad.Example. # note\n");
        for blocked in ["evil.test", "a.b.evil.test", "EVIL.TEST.", "bad.example"] {
            assert!(list.blocks(blocked), "{blocked}");
        }
        for allowed in ["notevil.test", "evil.test.example", "test", "example.com", "", "."] {
            assert!(!list.blocks(allowed), "{allowed}");
        }
    }

    #[test]
    fn only_complete_hashes_are_accepted() {
        let good = "ab".repeat(32);
        let list = HashList::parse(&format!("# feed\n{good}\nabcd\n{}\n{}\n", "zz".repeat(32), "é".repeat(32)));
        assert!(list.contains(&[0xab; 32]));
        assert_eq!(list.len(), 1);
    }
}
