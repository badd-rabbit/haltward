//! Builds the threat pack every day, and signs new versions of Haltward. Runs on GitHub, or by hand. Never ships to people.

mod filter;

use clap::{Parser, Subcommand};
use filter::PublicSuffixes;
use haltward_engine::{DomainList, Engine, HashList, inspect_rules};
use haltward_pack::{
    Archive, Pack, Release, RuleFile, Source, open, open_release, parse_key, public_key, seal, seal_release,
};
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const SITES: &str = "https://phish.co.za/latest/phishing-domains-ACTIVE.txt";
const RULES: &str = "https://codeload.github.com/Neo23x0/signature-base/tar.gz/refs/heads/master";
const POPULAR: &str = "https://tranco-list.eu/top-1m.csv.zip";
const SUFFIXES: &str = "https://publicsuffix.org/list/public_suffix_list.dat";
/// Below this, the author calls a rule a hint. Those would only worry people.
const SURE_ENOUGH: i64 = 75;
/// If a source shrinks below these, it is broken. Keep the last good pack instead.
const FEWEST: [(&str, usize); 3] = [("websites", 100_000), ("fingerprints", 500), ("rule files", 300)];
/// If any of these is ever blocked, a filter has failed.
const MUST_WORK: &[&str] = &[
    "google.com",
    "docs.google.com",
    "apple.com",
    "icloud.com",
    "microsoft.com",
    "login.microsoftonline.com",
    "github.com",
    "raw.githubusercontent.com",
    "amazon.com",
    "amazon.ie",
    "paypal.com",
    "facebook.com",
    "whatsapp.com",
    "nflxvideo.net",
    "wikipedia.org",
    "gov.uk",
    "cloudflare.com",
];

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    action: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Create a signing key. Prints only the public half.
    Key { file: PathBuf },
    /// Download the sources, filter them and sign the result.
    Build {
        /// The signing key. Without it, the key is read from HALTWARD_PACK_KEY.
        #[arg(long)]
        key: Option<PathBuf>,
        #[arg(long)]
        out: PathBuf,
        /// Keeps the downloads. Files already there are used again.
        #[arg(long)]
        work: PathBuf,
        /// Folders of harmless programs. Anything that matches them is left out.
        #[arg(long)]
        harmless: Vec<PathBuf>,
    },
    /// Sign a new version of Haltward.
    Release {
        /// The signing key. Without it, the key is read from HALTWARD_RELEASE_KEY.
        #[arg(long)]
        key: Option<PathBuf>,
        #[arg(long)]
        version: String,
        #[arg(long)]
        out: PathBuf,
        /// The archives, such as `haltward-macos.tar.gz`. The name says which system each one is for.
        #[arg(required = true)]
        archives: Vec<PathBuf>,
    },
}

type Outcome<T> = Result<T, Box<dyn std::error::Error>>;

fn main() -> Outcome<()> {
    match Cli::parse().action {
        Action::Key { file } => {
            let mut secret = [0; 32];
            File::open("/dev/urandom")?.read_exact(&mut secret)?;
            let hex: String = secret.iter().map(|b| format!("{b:02x}")).collect();
            let mut options = OpenOptions::new();
            // Never replaces a key: losing the old one would end updates for everyone.
            options.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            writeln!(options.open(file)?, "{hex}")?;
            println!("{}", public_key(&secret).iter().map(|b| format!("{b:02x}")).collect::<String>());
            Ok(())
        }
        Action::Build { key, out, work, harmless } => {
            let key = signing_key(key, "HALTWARD_PACK_KEY")?;
            let pack = build(&work, &harmless)?;
            let sealed = seal(&pack, &key)?;
            open(&sealed, &public_key(&key))?;
            fs::write(&out, &sealed)?;
            println!("Wrote {} ({:.1} MB).", out.display(), sealed.len() as f64 / 1e6);
            Ok(())
        }
        Action::Release { key, version, out, archives } => {
            let key = signing_key(key, "HALTWARD_RELEASE_KEY")?;
            let archives = archives.iter().map(|file| Archive::of(file)).collect::<Result<_, _>>()?;
            let sealed = seal_release(&Release { version, archives }, &key)?;
            // What nobody could install must not be published.
            let release = open_release(&sealed, &public_key(&key))?;
            fs::write(&out, sealed)?;
            println!("Wrote {} for Haltward {}.", out.display(), release.version);
            Ok(())
        }
    }
}

fn signing_key(file: Option<PathBuf>, variable: &str) -> Outcome<[u8; 32]> {
    let key = match file {
        Some(file) => fs::read_to_string(file)?,
        None => std::env::var(variable)?,
    };
    Ok(parse_key(&key).ok_or("the signing key is not 64 hexadecimal digits")?)
}

fn build(work: &Path, harmless: &[PathBuf]) -> Outcome<Pack> {
    fs::create_dir_all(work)?;
    let listed = fs::read(download(work, "sites.txt", SITES)?)?;
    let suffixes = PublicSuffixes::parse(&fs::read_to_string(download(work, "suffixes.txt", SUFFIXES)?)?);
    let popular = run("unzip", &["-p", &download(work, "popular.zip", POPULAR)?.to_string_lossy()])?;
    let rules = work.join("rules");
    if !rules.exists() {
        let archive = download(work, "rules.tar.gz", RULES)?;
        fs::create_dir(&rules)?;
        run("tar", &["xzf", &archive.to_string_lossy(), "-C", &rules.to_string_lossy(), "--strip-components", "1"])?;
    }

    let mut sites = filter::sites(&String::from_utf8_lossy(&listed), &String::from_utf8_lossy(&popular), &suffixes);
    println!("Websites: {} of {} listed.", sites.len(), listed.iter().filter(|b| **b == b'\n').count());
    let list = DomainList::parse(&sites.join("\n"));
    if let Some(site) = MUST_WORK.iter().find(|site| list.blocks(site)) {
        return Err(format!("{site} would be blocked").into());
    }
    sites.push(String::new());

    let mut fingerprints = filter::fingerprints(&String::from_utf8_lossy(&fs::read(rules.join("iocs/hash-iocs.txt"))?));
    let (mut files, mut muted) = read_rules(&rules.join("yara"))?;
    mute_false_alarms(&files, &mut fingerprints, &mut muted, harmless)?;
    // A file with nothing left to say only costs memory.
    let mut active = 0;
    files.retain(|file| {
        let left =
            inspect_rules(&file.text).map_or(0, |rules| rules.iter().filter(|r| !muted.contains(&r.name)).count());
        active += left;
        left > 0
    });
    println!("Fingerprints: {}. Rules: {active} in {} files.", fingerprints.len(), files.len());

    for ((name, fewest), found) in FEWEST.iter().zip([sites.len(), fingerprints.len(), files.len()]) {
        if found < *fewest {
            return Err(format!("only {found} {name}, expected at least {fewest}").into());
        }
    }
    let mut muted: Vec<String> = muted.into_iter().collect();
    muted.sort_unstable();
    let source = |name: &str, link: &str, licence: &str| Source {
        name: name.into(),
        link: link.into(),
        licence: licence.into(),
    };
    Ok(Pack {
        number: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
        sites: sites.join("\n"),
        fingerprints: fingerprints.join("\n"),
        rules: files,
        muted,
        sources: vec![
            source(
                "Phishing.Database",
                "https://github.com/Phishing-Database/Phishing.Database",
                &fs::read_to_string("rules/licences/phishing-database.txt")?,
            ),
            source(
                "signature-base",
                "https://github.com/Neo23x0/signature-base",
                &fs::read_to_string(rules.join("LICENSE"))?,
            ),
        ],
    })
}

fn read_rules(folder: &Path) -> Outcome<(Vec<RuleFile>, HashSet<String>)> {
    let mut paths: Vec<PathBuf> = fs::read_dir(folder)?.flatten().map(|e| e.path()).collect();
    paths.retain(|p| p.extension().is_some_and(|e| e == "yar"));
    paths.sort();
    let (mut files, mut muted) = (vec![], HashSet::new());
    let (mut unlicensed, mut unusable) = (0, 0);
    for path in paths {
        let text = String::from_utf8_lossy(&fs::read(&path)?).into_owned();
        if !filter::may_republish(&text) {
            unlicensed += 1;
            continue;
        }
        let Ok(rules) = inspect_rules(&text) else {
            unusable += 1;
            continue;
        };
        muted.extend(
            rules
                .into_iter()
                .filter(|r| r.score.is_some_and(|s| s < SURE_ENOUGH) || r.name.starts_with("SUSP"))
                .map(|r| r.name),
        );
        files.push(RuleFile { name: path.file_name().unwrap_or_default().to_string_lossy().into_owned(), text });
    }
    println!("Rule files: {} used, {unlicensed} without a clear open licence, {unusable} unusable.", files.len());
    Ok((files, muted))
}

fn mute_false_alarms(
    files: &[RuleFile],
    fingerprints: &mut Vec<String>,
    muted: &mut HashSet<String>,
    harmless: &[PathBuf],
) -> Outcome<()> {
    let texts: Vec<(&str, &str)> = files.iter().map(|f| (f.name.as_str(), f.text.as_str())).collect();
    let engine = Engine::with_pack(&texts, muted.clone(), HashList::default())?;
    let (mut checked, mut known) = (0, HashSet::new());
    for folder in harmless {
        engine.scan_tree(folder, &mut |path, result| {
            let Ok(report) = result else { return };
            checked += 1;
            known.extend(report.fingerprint);
            for finding in report.findings {
                let name = finding.rule.split(" by ").next().unwrap_or_default().to_string();
                if muted.insert(name.clone()) {
                    println!("False alarm, left out: {name} ({})", path.display());
                }
            }
        });
    }
    fingerprints.retain(|f| !known.contains(f));
    println!("Checked against {checked} harmless files.");
    Ok(())
}

fn download(work: &Path, name: &str, link: &str) -> Outcome<PathBuf> {
    let path = work.join(name);
    if !path.exists() {
        let part = work.join(format!("{name}.part"));
        run(
            "curl",
            &[
                "-q",
                "--proto",
                "=https",
                "-fsSL",
                "--retry",
                "3",
                "--max-time",
                "300",
                "-o",
                &part.to_string_lossy(),
                link,
            ],
        )?;
        fs::rename(part, &path)?;
    }
    Ok(path)
}

fn run(program: &str, args: &[&str]) -> Outcome<Vec<u8>> {
    let output = Command::new(program).args(args).output()?;
    if output.status.success() {
        Ok(output.stdout)
    } else {
        Err(format!("{program}: {}", String::from_utf8_lossy(&output.stderr).trim()).into())
    }
}
