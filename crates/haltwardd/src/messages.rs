//! Every sentence the service says: what happened, what we did, what to do.

use haltward_engine::{Report, redact};
use haltward_ipc::{BAD_WEBSITE, Event, Outcome};
use std::path::Path;

const LONGEST: usize = 300;

fn event(report: &Report, outcome: Outcome, title: &str, body: String, subject: &str, user: u32) -> Event {
    let subject = subject.chars().map(|c| if c.is_control() { ' ' } else { c }).take(LONGEST).collect();
    let rules = report.findings.iter().map(|f| f.rule.to_string()).collect();
    Event { time: crate::now(), outcome, title: title.into(), body, subject, rules, user }
}

/// The most serious reason, in the rule's own words.
pub fn reason(report: &Report) -> &str {
    report.findings.iter().max_by_key(|f| f.verdict).map_or("It looks unsafe.", |f| f.summary.as_ref())
}

pub fn command_stopped(report: &Report, command: &str, user: u32) -> Event {
    let body = format!("{} We closed it right away. If you pasted it from a website, close that page.", reason(report));
    event(report, Outcome::Stopped, "We stopped a dangerous command", body, &redact(command), user)
}

pub fn command_prevented(report: &Report, command: &str, user: u32) -> Event {
    let body =
        format!("{} We stopped it before it ran. If you pasted it from a website, close that page.", reason(report));
    event(report, Outcome::Stopped, "We stopped a dangerous command", body, &redact(command), user)
}

pub fn command_not_stopped(report: &Report, command: &str, why: &str, user: u32) -> Event {
    let body = format!(
        "{} We could not stop it because {why}. Disconnect from the internet and check this computer with your antivirus app.",
        reason(report)
    );
    event(report, Outcome::Failed, "A dangerous command ran", body, &redact(command), user)
}

pub fn command_noticed(report: &Report, command: &str, user: u32) -> Event {
    let body = format!("{} We let it run. If you did not start it, close it.", reason(report));
    event(report, Outcome::Noticed, "Check a command that is running", body, &redact(command), user)
}

pub fn site_blocked(site: &str, user: u32) -> Event {
    let body = format!(
        "{site} is on a list of websites that steal passwords or money. We did not let it open. \
         If you are sure it is safe, open Haltward and choose Trust this website."
    );
    let report = Report::default();
    let mut event = event(&report, Outcome::Stopped, "We blocked a dangerous website", body, site, user);
    event.rules = vec![BAD_WEBSITE.into()];
    event
}

pub fn file_held(report: &Report, path: &Path, user: u32) -> Event {
    let body =
        format!("{} We moved it to quarantine, so it cannot run. You do not need to do anything.", reason(report));
    event(report, Outcome::Quarantined, "We locked away a dangerous file", body, &path.to_string_lossy(), user)
}

pub fn file_not_held(report: &Report, path: &Path, why: &str, user: u32) -> Event {
    let body = format!("{} We could not move it because {why}. Do not open it. Delete it yourself.", reason(report));
    event(report, Outcome::Failed, "A dangerous file needs your help", body, &path.to_string_lossy(), user)
}

pub fn file_noticed(report: &Report, path: &Path, user: u32) -> Event {
    let body = format!("{} We left it where it is. Open it only if you trust where it came from.", reason(report));
    event(report, Outcome::Noticed, "Check a file before opening it", body, &path.to_string_lossy(), user)
}
