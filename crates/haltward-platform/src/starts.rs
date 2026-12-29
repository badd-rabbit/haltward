//! Windows reports every program that starts, with its command, to an administrator who asks.

use crate::ProcessEvent;
use ferrisetw::EventRecord;
use ferrisetw::parser::Parser;
use ferrisetw::provider::{Provider, kernel_providers};
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::{KernelTrace, LoggingMode, TraceProperties, stop_trace_by_name};
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

const START: u8 = 1;
/// Windows passes reports on at least this often. The usual second would give a command far too much time.
const PASS_ON_MS: u64 = 20;
/// With this mode, Windows reads the time above in milliseconds instead of seconds.
const IN_MILLISECONDS: u32 = 0x10;

pub struct Starts {
    /// Ends the reports when dropped.
    _trace: KernelTrace,
    events: Receiver<ProcessEvent>,
}

impl Starts {
    /// Nothing without administrator rights.
    pub fn new() -> Option<Self> {
        // Tests run beside an installed guard, so every copy has its own name. A name left by a crashed copy with the
        // same number would block this one.
        let name = format!("Haltward-{}", std::process::id());
        let _ = stop_trace_by_name(&name);
        let (sender, events) = channel();
        let tell = move |record: &EventRecord, schemas: &SchemaLocator| {
            if record.opcode() != START {
                return;
            }
            let Ok(schema) = schemas.event_schema(record) else { return };
            let fields = Parser::create(record, &schema);
            let (Ok(pid), Ok(command)) =
                (fields.try_parse::<u32>("ProcessId"), fields.try_parse::<String>("CommandLine"))
            else {
                return;
            };
            let _ = sender.send(ProcessEvent {
                pid,
                parent: fields.try_parse::<u32>("ParentId").ok(),
                start_time: since_1970(record.raw_timestamp()),
                user: None,
                group: None,
                argv: arguments(&command),
            });
        };
        let mut properties =
            TraceProperties { flush_timer: Duration::from_secs(PASS_ON_MS), ..TraceProperties::default() };
        properties.log_file_mode |= LoggingMode::from_bits_retain(IN_MILLISECONDS);
        let trace = KernelTrace::new()
            .named(name)
            .set_trace_properties(properties)
            .enable(Provider::kernel(&kernel_providers::PROCESS_PROVIDER).add_callback(tell).build())
            .start_and_process()
            .ok()?;
        Some(Self { _trace: trace, events })
    }

    pub fn poll(&self) -> Vec<ProcessEvent> {
        self.events.try_iter().collect()
    }
}

/// Windows counts tenths of a microsecond since 1601.
fn since_1970(time: i64) -> u64 {
    const BETWEEN: u64 = 11_644_473_600_000_000;
    (u64::try_from(time).unwrap_or(0) / 10).saturating_sub(BETWEEN)
}

/// Splits a command the way Windows programs do: spaces separate, quotes hold together, and backslashes only
/// matter in front of a quote.
pub fn arguments(command: &str) -> Vec<String> {
    let (mut found, mut current, mut quoted, mut slashes) = (vec![], None::<String>, false, 0);
    let mut chars = command.trim_end_matches('\0').chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            slashes += 1;
            current.get_or_insert_default();
            continue;
        }
        // The program itself comes first, and there a backslash never protects a quote.
        let protects = c == '"' && !found.is_empty();
        if slashes > 0 {
            let kept = if protects { slashes / 2 } else { slashes };
            current.get_or_insert_default().extend(std::iter::repeat_n('\\', kept));
        }
        let is_plain_quote = protects && slashes % 2 == 1;
        slashes = 0;
        match c {
            '"' if is_plain_quote => current.get_or_insert_default().push('"'),
            '"' if quoted && !found.is_empty() && chars.peek() == Some(&'"') => {
                chars.next();
                current.get_or_insert_default().push('"');
            }
            '"' => {
                quoted = !quoted;
                current.get_or_insert_default();
            }
            ' ' | '\t' if !quoted => found.extend(current.take()),
            _ => current.get_or_insert_default().push(c),
        }
    }
    if slashes > 0 {
        current.get_or_insert_default().extend(std::iter::repeat_n('\\', slashes));
    }
    found.extend(current);
    found
}

#[cfg(test)]
mod tests {
    use super::{Starts, arguments};
    use crate::ProcessWatcher;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    /// Tests on the project's servers and by its owner run as an administrator. Without that there is nothing to test.
    #[test]
    fn even_the_shortest_commands_are_reported_and_can_be_stopped() {
        // Both would have the same name, so this one has to end first.
        if Starts::new().is_none() {
            eprintln!("skipped, because this needs an administrator");
            return;
        }
        let mut watcher = ProcessWatcher::new().unwrap();
        let first = watcher.poll().unwrap();
        assert!(first.iter().any(|event| event.pid == std::process::id()), "programs already running are missing");
        let mut short = Command::new("cmd").args(["/d", "/c", "rem haltward-marker"]).spawn().unwrap();
        short.wait().unwrap();
        let mut long = Command::new("ping").args(["-n", "30", "127.0.0.1"]).stdout(Stdio::null()).spawn().unwrap();
        let (began, mut events) = (Instant::now(), vec![]);
        // Usually a few hundredths of a second, but a busy computer can take much longer.
        let missing = |events: &[crate::ProcessEvent]| {
            [short.id(), long.id()].iter().any(|pid| !events.iter().any(|event| event.pid == *pid))
        };
        while missing(&events) && began.elapsed() < Duration::from_secs(15) {
            events.extend(watcher.poll().unwrap());
            std::thread::sleep(Duration::from_millis(5));
        }
        let of = |pid: u32| events.iter().find(|event| event.pid == pid).expect("a program was not reported");
        assert_eq!(of(short.id()).argv, ["cmd", "/d", "/c", "rem haltward-marker"]);
        assert_eq!(of(short.id()).parent, Some(std::process::id()));
        assert_eq!(crate::stop(long.id(), of(long.id()).start_time), Ok(vec![long.id()]));
        long.wait().unwrap();
    }

    #[test]
    fn commands_are_split_like_windows_does() {
        for (command, wanted) in [
            (r#""C:\Program Files\a.exe" -c "x y""#, vec![r"C:\Program Files\a.exe", "-c", "x y"]),
            (r#"a "b\"c" d\\ "e\\" f"#, vec!["a", r#"b"c"#, r"d\\", r"e\", "f"]),
            (r#"a "" b""#, vec!["a", "", "b"]),
            (r#"cmd /c "echo ""hi"" & dir""#, vec!["cmd", "/c", r#"echo "hi" & dir"#]),
            (r"a.exe   C:\x\ ", vec!["a.exe", r"C:\x\"]),
            ("", vec![]),
            ("a\0", vec!["a"]),
        ] {
            assert_eq!(arguments(command), wanted, "{command}");
        }
    }
}
