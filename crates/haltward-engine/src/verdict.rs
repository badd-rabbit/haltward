use std::borrow::Cow;

/// How sure Haltward is. Only [`Verdict::Dangerous`] may ever lead to action.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    Clear,
    Unsure,
    Dangerous,
}

/// One reason for a verdict, written for a person who is not technical.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub rule: Cow<'static, str>,
    pub verdict: Verdict,
    pub summary: Cow<'static, str>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub findings: Vec<Finding>,
    /// SHA-256 of a scanned file. Lets the quarantine confirm it moves the very file that was judged.
    pub fingerprint: Option<String>,
    /// Its first 8 bytes, enough to remember a file that passed.
    pub fingerprint_start: Option<u64>,
}

impl Report {
    /// The most serious finding decides. No findings means clear.
    pub fn verdict(&self) -> Verdict {
        self.findings.iter().map(|f| f.verdict).max().unwrap_or(Verdict::Clear)
    }

    /// Adds a finding once, keeping the first wording for each rule.
    pub fn add(&mut self, finding: Finding) {
        if !self.findings.iter().any(|f| f.rule == finding.rule) {
            self.findings.push(finding);
        }
    }
}
