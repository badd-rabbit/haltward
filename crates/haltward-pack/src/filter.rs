//! Decides what may go into the pack. Public lists contain mistakes, and a mistake here blocks someone's bank.

use std::collections::{HashMap, HashSet};

/// Websites so widely used that a listing is almost certainly a mistake.
const POPULAR: usize = 100_000;
/// A popular site with this many listed addresses hosts other people's pages.
const HOSTS_OTHERS: usize = 50;
/// The very biggest sites, whose addresses belong to themselves.
const GIANTS: usize = 200;

pub struct PublicSuffixes(HashSet<String>);

impl PublicSuffixes {
    pub fn parse(text: &str) -> Self {
        let rules = text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with("//"));
        Self(rules.map(str::to_ascii_lowercase).collect())
    }

    /// The part someone registered: `example.co.uk` for `www.example.co.uk`. `None` for a suffix itself.
    pub fn registered<'a>(&self, site: &'a str) -> Option<&'a str> {
        let starts: Vec<usize> =
            std::iter::once(0).chain(site.char_indices().filter(|(_, c)| *c == '.').map(|(i, _)| i + 1)).collect();
        for (i, start) in starts.iter().enumerate() {
            let rest = &site[*start..];
            if self.0.contains(&format!("!{rest}")) {
                return Some(rest);
            }
            let wildcard = starts.get(i + 1).is_some_and(|next| self.0.contains(&format!("*.{}", &site[*next..])));
            if wildcard || self.0.contains(rest) || i + 1 == starts.len() {
                return i.checked_sub(1).map(|before| &site[starts[before]..]);
            }
        }
        None
    }
}

/// `popular` is ordered from the most visited site down.
pub fn sites(text: &str, popular: &str, suffixes: &PublicSuffixes) -> Vec<String> {
    let rank: HashMap<&str, usize> = popular
        .lines()
        .take(POPULAR)
        .filter_map(|line| line.split_once(','))
        .enumerate()
        .map(|(rank, (_, site))| (site.trim(), rank))
        .collect();
    let listed: HashSet<String> = text
        .lines()
        .map(|line| line.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|site| is_website(site) && suffixes.registered(site).is_some())
        .collect();
    let mut per_owner: HashMap<&str, usize> = HashMap::new();
    for site in &listed {
        *per_owner.entry(suffixes.registered(site).unwrap_or(site)).or_default() += 1;
    }
    let keep = |site: &str| {
        let owner = suffixes.registered(site).unwrap_or(site);
        match rank.get(owner) {
            None => true,
            Some(rank) => site != owner && *rank >= GIANTS && per_owner[owner] >= HOSTS_OTHERS,
        }
    };
    let kept: HashSet<&str> = listed.iter().map(String::as_str).filter(|site| keep(site)).collect();
    // Blocking a site blocks everything beneath it, so those entries add nothing.
    let covered = |site: &str| site.match_indices('.').any(|(dot, _)| kept.contains(&site[dot + 1..]));
    let mut sites: Vec<String> = kept.iter().filter(|s| !covered(s)).map(ToString::to_string).collect();
    sites.sort_unstable();
    sites
}

fn is_website(site: &str) -> bool {
    let labels: Vec<&str> = site.split('.').collect();
    site.len() <= 253
        && labels.len() > 1
        && labels.iter().all(|label| {
            (1..=63).contains(&label.len())
                && label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        })
        // Leaves out numeric addresses, which DNS never sees.
        && labels[labels.len() - 1].bytes().any(|b| b.is_ascii_alphabetic())
}

/// Reads `SHA256;note` lines. Leaves out files that are only outdated or vulnerable, not malicious.
pub fn fingerprints(text: &str) -> Vec<String> {
    const HARMLESS: &[&str] = &["revocation", "vulnerable", "driver", "legit", "benign", "psexec", "clean"];
    let mut found: Vec<String> = text
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .filter_map(|line| line.split_once(';'))
        .filter(|(_, note)| !HARMLESS.iter().any(|word| note.to_lowercase().contains(word)))
        .map(|(hash, _)| hash.trim().to_ascii_lowercase())
        .filter(|hash| hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()))
        .collect();
    found.sort_unstable();
    found.dedup();
    found
}

/// True if every rule in the file may be republished. One unclear rule leaves out the whole file.
pub fn may_republish(rules: &str) -> bool {
    const OPEN: &[&str] = &["detection rule license", "detection-rule-license", "\"mit\"", "bsd 2-clause", "cc by 4.0"];
    const CLOSED: &[&str] = &["gnu", "gpl", "by-nc", "noncommercial", "non-commercial", "all rights reserved"];
    rules.lines().map(str::to_lowercase).all(|line| {
        let states_licence = line.trim_start().starts_with("license") && line.contains('=');
        let comment = line.trim_start().starts_with(['/', '*', '#']) || line.contains("licen");
        (!states_licence || OPEN.iter().any(|l| line.contains(l)))
            && !(comment && CLOSED.iter().any(|l| line.contains(l)))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn popular_sites_stay_but_pages_they_host_can_be_blocked() {
        let suffixes = PublicSuffixes::parse("// note\ncom\nie\nco.uk\n*.ck\n!www.ck\ngithub.io\n");
        for (site, owner) in [
            ("www.shop.co.uk", Some("shop.co.uk")),
            ("co.uk", None),
            ("a.b.ck", Some("a.b.ck")),
            ("b.ck", None),
            ("www.ck", Some("www.ck")),
            ("me.github.io", Some("me.github.io")),
            ("x.unknown", Some("x.unknown")),
        ] {
            assert_eq!(suffixes.registered(site), owner, "{site}");
        }

        let mut popular: String = (0..GIANTS - 1).map(|i| format!("{i},giant{i}.com\n")).collect();
        popular += "200,google.com\n201,amazon.ie\n202,freehost.com\n";
        let mut listed = "Amazon.ie\nwww.amazon.ie\ndocs.google.com\ngithub.io\nme.github.io\nevil.com\nlogin.evil.com\nfreehost.com\n1.2.3.4\n<b>.com\nlocalhost\n".to_string();
        listed.extend((0..HOSTS_OTHERS).map(|i| format!("bad{i}.freehost.com\nx{i}.google.com\n")));
        let kept = sites(&listed, &popular, &suffixes);
        assert_eq!(kept.len(), HOSTS_OTHERS + 2, "{kept:?}");
        for wanted in ["me.github.io", "evil.com", "bad0.freehost.com"] {
            assert!(kept.iter().any(|s| s == wanted), "{wanted}");
        }
    }

    #[test]
    fn only_openly_licensed_rules_are_used() {
        assert!(may_republish(
            "rule a { meta: license = \"Detection Rule License 1.1\" condition: true }"
                .replace("meta: ", "meta:\n")
                .as_str()
        ));
        assert!(may_republish("// Written by Ann\nrule a { condition: true }"));
        assert!(!may_republish("  license = \"https://creativecommons.org/licenses/by-nc/4.0/\""));
        assert!(!may_republish("  license = \"See license at https://example.com\""));
        assert!(!may_republish("/*\n  This Yara ruleset is under the GNU-GPLv2 license\n*/"));
    }

    #[test]
    fn outdated_but_harmless_files_are_not_malware() {
        let (bad, old) = ("AB".repeat(32), "cd".repeat(32));
        let text = format!(
            "# {bad};example\n{bad};Trojan\n{old};UEFI BIOS revocation list\nd41d8cd98f00b204e9800998ecf8427e;MD5\n"
        );
        assert_eq!(fingerprints(&text), ["ab".repeat(32)]);
    }
}
