//! Haltward's detection logic. It reads and judges; it never kills, moves or changes anything.

mod command;
mod file;
mod lists;
mod redact;
mod shell;
mod verdict;

pub use command::{analyze_argv, analyze_command, analyze_pipeline, analyze_program};
pub use file::{Checker, Engine, EngineError, RuleInfo, ScanError, inspect_rules};
pub use lists::{DomainList, HashList};
pub use redact::redact;
pub use verdict::{Finding, Report, Verdict};
