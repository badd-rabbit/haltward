use crate::lists::start_of;
use crate::{Finding, HashList, Report, Verdict};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::{File, Metadata};
use std::io::{Read, Seek};
use std::path::Path;
use std::time::Duration;
use walkdir::WalkDir;
use yara_x::{MetaValue, Rules, Scanner};

const BUILTIN_RULES: &str = include_str!("../../../rules/yara/core.yar");
/// Larger files are read in pieces instead of being held in memory.
const IN_MEMORY_LIMIT: u64 = 64 * 1024 * 1024;
const TIME_LIMIT: Duration = Duration::from_secs(30);

#[derive(Debug, thiserror::Error)]
#[error("the detection rules could not be loaded: {0}")]
pub struct EngineError(String);

/// Why a file was not fully checked. It must never be reported as clear.
#[derive(Debug, thiserror::Error)]
pub enum ScanError {
    #[error("it is not a regular file")]
    NotAFile,
    #[error("it is stored in the cloud and has not been downloaded")]
    NotDownloaded,
    /// The privacy settings of macOS, which differ from ordinary file permissions.
    #[error("macOS has not allowed this app to read it")]
    KeptPrivate,
    #[error("checking took too long")]
    TimedOut,
    #[error("{0}")]
    Unreadable(String),
}

/// Raise this when files are read or judged differently, so files that passed before are checked again.
const VERSION: u32 = 1;

/// Marks rules that came with the threat pack.
const PACK: &str = "pack/";

pub struct Engine {
    rules: Rules,
    hashes: HashList,
    muted: HashSet<String>,
    rules_id: [u8; 32],
}

/// Checks one file after another. Getting ready takes longer than checking a small file, so keep it.
pub struct Checker<'a> {
    engine: &'a Engine,
    scanner: Scanner<'a>,
}

/// What the pack builder needs to know about a rule.
pub struct RuleInfo {
    pub name: String,
    /// How sure its author is, out of 100.
    pub score: Option<i64>,
}

/// Lists the rules in a file, or explains why they cannot be used.
pub fn inspect_rules(text: &str) -> Result<Vec<RuleInfo>, EngineError> {
    let rules = compile(&[("one", text)])?;
    Ok(rules
        .iter()
        .filter(|rule| rule.namespace().starts_with(PACK))
        .map(|rule| RuleInfo {
            name: rule.identifier().to_string(),
            score: rule.metadata().find_map(|(name, value)| match value {
                MetaValue::Integer(score) if name == "score" => Some(score),
                _ => None,
            }),
        })
        .collect())
}

fn compile(pack: &[(&str, &str)]) -> Result<Rules, EngineError> {
    let mut compiler = yara_x::Compiler::new();
    // A rule file must not be able to read other files.
    compiler.enable_includes(false);
    compiler.add_source(BUILTIN_RULES).map_err(|e| EngineError(e.to_string()))?;
    for (name, text) in pack {
        compiler.new_namespace(&format!("{PACK}{name}"));
        compiler.add_source(*text).map_err(|e| EngineError(format!("{name}: {e}")))?;
    }
    Ok(compiler.build())
}

/// Stands for everything that decides whether a file passes, except the fingerprints.
fn rules_id(pack: &[(&str, &str)], muted: &HashSet<String>) -> [u8; 32] {
    let mut hash = Sha256::new();
    let mut add = |text: &str| {
        hash.update((text.len() as u64).to_le_bytes());
        hash.update(text);
    };
    add(&format!("{VERSION} {}", env!("CARGO_PKG_VERSION")));
    pack.iter().for_each(|(name, text)| [name, text].into_iter().for_each(|text| add(text)));
    let mut muted: Vec<&String> = muted.iter().collect();
    muted.sort();
    muted.into_iter().for_each(|name| add(name));
    hash.finalize().into()
}

impl Engine {
    pub fn builtin() -> Result<Self, EngineError> {
        Self::new(BUILTIN_RULES, HashList::default())
    }

    /// `rules` is YARA source. Never load precompiled rules from outside: YARA-X does not consider that safe.
    pub fn new(rules: &str, hashes: HashList) -> Result<Self, EngineError> {
        let compiled = yara_x::compile(rules).map_err(|e| EngineError(e.to_string()))?;
        Ok(Self { rules: compiled, hashes, muted: HashSet::new(), rules_id: rules_id(&[("", rules)], &HashSet::new()) })
    }

    /// The built-in rules plus those of a threat pack, given as name and source. Pack rules only ever lead to
    /// `Unsure`: they are written for experts, and a wrong one must not take anyone's file away.
    pub fn with_pack(pack: &[(&str, &str)], muted: HashSet<String>, hashes: HashList) -> Result<Self, EngineError> {
        let mut all = vec![("", BUILTIN_RULES)];
        all.extend(pack);
        Ok(Self { rules: compile(pack)?, hashes, rules_id: rules_id(&all, &muted), muted })
    }

    pub fn scan_file(&self, path: &Path) -> Result<Report, ScanError> {
        self.scan_with(&mut self.scanner(), path)
    }

    pub fn checker(&self) -> Checker<'_> {
        Checker { engine: self, scanner: self.scanner() }
    }

    /// Changes whenever a file that passed might no longer pass, apart from new fingerprints.
    pub fn rules_id(&self) -> &[u8; 32] {
        &self.rules_id
    }

    /// Whether a file that passed may now be known malware. `start` comes from `Report::fingerprint_start`.
    pub fn may_know(&self, start: u64) -> bool {
        self.hashes.may_contain(start)
    }

    /// How many files `scan_tree` would visit.
    pub fn count_files(root: &Path) -> u64 {
        WalkDir::new(root).into_iter().flatten().map(|entry| u64::from(entry.file_type().is_file())).sum()
    }

    /// Checks every regular file under `root`. Does not follow links, so loops cannot trap it.
    pub fn scan_tree(&self, root: &Path, on_file: &mut dyn FnMut(&Path, Result<Report, ScanError>)) {
        let mut scanner = self.scanner();
        for entry in WalkDir::new(root).follow_links(false) {
            match entry {
                Ok(entry) if entry.file_type().is_file() => {
                    let result = self.scan_with(&mut scanner, entry.path());
                    on_file(entry.path(), result);
                }
                Ok(_) => {}
                Err(error) => {
                    let path = error.path().unwrap_or(root).to_path_buf();
                    let text = error.to_string();
                    let error = error.into_io_error().map_or(ScanError::Unreadable(text), unreadable);
                    on_file(&path, Err(error));
                }
            }
        }
    }

    fn scanner(&self) -> Scanner<'_> {
        let mut scanner = Scanner::new(&self.rules);
        scanner.set_timeout(TIME_LIMIT);
        scanner
    }

    fn scan_with(&self, scanner: &mut Scanner<'_>, path: &Path) -> Result<Report, ScanError> {
        // Look before opening: opening a named pipe would wait forever.
        let info = std::fs::metadata(path).map_err(unreadable)?;
        if !info.is_file() {
            return Err(ScanError::NotAFile);
        }
        if in_cloud_only(&info) {
            return Err(ScanError::NotDownloaded);
        }
        self.scan_opened(scanner, File::open(path).map_err(unreadable)?, path)
    }

    fn scan_opened(&self, scanner: &mut Scanner<'_>, mut file: File, path: &Path) -> Result<Report, ScanError> {
        let info = file.metadata().map_err(unreadable)?;
        if !info.is_file() {
            return Err(ScanError::NotAFile);
        }
        if in_cloud_only(&info) {
            return Err(ScanError::NotDownloaded);
        }

        let mut report = Report::default();
        let (hash, results) = if info.len() <= IN_MEMORY_LIMIT {
            // One read serves both checks, so the file cannot change between them.
            let mut bytes = Vec::with_capacity(info.len() as usize);
            (&mut file).take(IN_MEMORY_LIMIT + 1).read_to_end(&mut bytes).map_err(unreadable)?;
            if bytes.len() as u64 > IN_MEMORY_LIMIT {
                return Err(ScanError::Unreadable("it changed while being checked".into()));
            }
            let hash: [u8; 32] = Sha256::digest(&bytes).into();
            (hash, self.collect(scanner.scan(&bytes))?)
        } else {
            let mut hasher = Sha256::new();
            let mut buffer = vec![0; 1024 * 1024];
            loop {
                match file.read(&mut buffer).map_err(unreadable)? {
                    0 => break,
                    n => hasher.update(&buffer[..n]),
                }
            }
            // `path` can be this same open file, which would continue where the reading above ended.
            file.rewind().map_err(unreadable)?;
            (hasher.finalize().into(), self.collect(scanner.scan_file(path))?)
        };

        report.fingerprint_start = Some(start_of(&hash));
        report.fingerprint = Some(hash.iter().map(|b| format!("{b:02x}")).collect());
        if self.hashes.contains(&hash) {
            report.add(Finding {
                rule: "known-malware".into(),
                verdict: Verdict::Dangerous,
                summary: "It is an exact copy of known malware.".into(),
            });
        }
        results.into_iter().for_each(|finding| report.add(finding));
        Ok(report)
    }

    fn collect(
        &self,
        results: Result<yara_x::ScanResults<'_, '_>, yara_x::ScanError>,
    ) -> Result<Vec<Finding>, ScanError> {
        let results = results.map_err(|error| match error {
            yara_x::ScanError::Timeout => ScanError::TimedOut,
            other => ScanError::Unreadable(other.to_string()),
        })?;
        Ok(results
            .matching_rules()
            .filter(|rule| !self.muted.contains(rule.identifier()))
            .map(|rule| {
                let meta = |wanted: &str| {
                    rule.metadata().find_map(|(name, value)| match value {
                        MetaValue::String(text) if name == wanted => Some(text.to_string()),
                        _ => None,
                    })
                };
                let from_pack = rule.namespace().starts_with(PACK);
                let high = !from_pack && meta("confidence").as_deref() == Some("high");
                // The rules' licence asks for the author to be named with every match.
                let name = match meta("author") {
                    Some(author) if from_pack => format!("{} by {author}", rule.identifier()),
                    _ => rule.identifier().to_string(),
                };
                Finding {
                    rule: name.into(),
                    verdict: if high { Verdict::Dangerous } else { Verdict::Unsure },
                    summary: match meta("summary") {
                        Some(summary) if !from_pack => summary.into(),
                        _ => "Parts of it look like known malware.".into(),
                    },
                }
            })
            .collect())
    }
}

impl Checker<'_> {
    pub fn scan_file(&mut self, path: &Path) -> Result<Report, ScanError> {
        self.engine.scan_with(&mut self.scanner, path)
    }

    /// Checks a file that is already open, for example by someone else because only they may.
    #[cfg(unix)]
    pub fn scan_open(&mut self, file: &File) -> Result<Report, ScanError> {
        use std::os::fd::AsRawFd;
        let mut again = file.try_clone().map_err(unreadable)?;
        again.rewind().map_err(unreadable)?;
        let path = format!("/dev/fd/{}", again.as_raw_fd());
        self.engine.scan_opened(&mut self.scanner, again, Path::new(&path))
    }

    /// Checks a file that is already open. Windows cannot name an open file, so a very large one is partly read
    /// again from `path`. The fingerprint always comes from the open file.
    #[cfg(windows)]
    pub fn scan_open(&mut self, file: &File, path: &Path) -> Result<Report, ScanError> {
        let mut again = file.try_clone().map_err(unreadable)?;
        again.rewind().map_err(unreadable)?;
        self.engine.scan_opened(&mut self.scanner, again, path)
    }
}

#[allow(clippy::needless_pass_by_value)]
fn unreadable(error: std::io::Error) -> ScanError {
    /// `EPERM`. Ordinary permissions give `EACCES` instead.
    const NOT_PERMITTED: i32 = 1;
    if cfg!(target_os = "macos") && error.raw_os_error() == Some(NOT_PERMITTED) {
        return ScanError::KeptPrivate;
    }
    ScanError::Unreadable(error.to_string())
}

/// Opening such a file would make iCloud download it.
#[cfg(target_os = "macos")]
fn in_cloud_only(info: &Metadata) -> bool {
    use std::os::macos::fs::MetadataExt;
    const SF_DATALESS: u32 = 0x4000_0000;
    info.st_flags() & SF_DATALESS != 0
}

#[cfg(windows)]
fn in_cloud_only(info: &Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const RECALL_ON_OPEN: u32 = 0x0004_0000;
    const RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;
    info.file_attributes() & (RECALL_ON_OPEN | RECALL_ON_DATA_ACCESS) != 0
}

#[cfg(not(any(target_os = "macos", windows)))]
fn in_cloud_only(_: &Metadata) -> bool {
    false
}
