//! Judges a terminal command. See `docs/features/commands.md` for the rule table.

use crate::shell::{Command, Dialect, GROUP, Word, parse, unescape};
use crate::{Finding, Report, Verdict};
use base64::Engine as _;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};

const MAX_BYTES: usize = 1_000_000;
const MAX_DEPTH: usize = 5;
const SHELLS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh", "fish"];
const INTERPRETERS: &[&str] = &["python", "python2", "python3", "perl", "ruby", "node", "php", "osascript"];
/// Words that sit in front of the real command.
const PREFIXES: &[&str] = &[
    "sudo", "doas", "env", "nohup", "command", "exec", "time", "xargs", "builtin", "if", "then", "else", "elif", "do",
    "while", "until", "!", "{",
];

/// Judges a line as typed or pasted into a terminal.
pub fn analyze_command(line: &str) -> Report {
    let mut analysis = Analysis::default();
    if line.len() > MAX_BYTES {
        analysis.flag(Rule::TooLong);
        return analysis.report;
    }
    analysis.script(line, 0);
    let words = without_quotes(line).replace('`', "");
    if has_word(&words, PS_RUN) {
        analysis.powershell(line, &words, false, false);
    }
    analysis.finish()
}

/// Judges a running process from its argument list, where quotes are already gone.
pub fn analyze_argv(argv: &[String]) -> Report {
    analyze_pipeline(std::slice::from_ref(&argv))
}

/// Judges separate running programs that feed each other, in order, as in `curl x | sh`.
pub fn analyze_pipeline<A: AsRef<[String]>>(programs: &[A]) -> Report {
    let mut analysis = Analysis::default();
    if programs.iter().flat_map(|p| p.as_ref()).map(String::len).sum::<usize>() > MAX_BYTES {
        analysis.flag(Rule::TooLong);
        return analysis.report;
    }
    let commands: Vec<Command> = programs
        .iter()
        .map(|argv| Command {
            words: argv.as_ref().iter().map(|text| Word { text: text.clone(), ..Word::default() }).collect(),
            ..Command::default()
        })
        .collect();
    analysis.pipeline(&commands, Data::default(), &mut Scope::default(), 0);
    analysis.finish()
}

/// Judges a running program, looking at its neighbours in a pipe only when that could matter.
/// The flag says whether the neighbours decided the result.
pub fn analyze_program(argv: &[String], neighbours: impl FnOnce() -> Vec<Vec<String>>) -> (Report, bool) {
    let alone = analyze_argv(argv);
    if alone.verdict() < Verdict::Dangerous && may_be_piped(argv) {
        let joined = analyze_pipeline(&neighbours());
        if joined.verdict() > alone.verdict() {
            return (joined, true);
        }
    }
    (alone, false)
}

/// True for programs that only make sense together with their neighbours in a pipe.
/// Cheap, so it can be asked about every program that starts.
fn may_be_piped(argv: &[String]) -> bool {
    let Some(first) = argv.first() else { return false };
    let name = program_name(first);
    matches!(name.as_str(), "curl" | "wget" | "base64")
        || (is_shell(&name) && argv[1..].iter().all(|a| a.starts_with('-') && !short_flag(a, 'c')))
        || (is_shell(&name) && argv.get(1).is_some_and(|a| a == "-s"))
}

#[derive(Clone, Copy)]
enum Rule {
    HiddenDownloadRun,
    EncodedRun,
    RawAddressRun,
    DownloadRun,
    ReverseShell,
    PasswordTheft,
    PasswordPrompt,
    RemoteMshta,
    RemoteLibrary,
    HiddenWindow,
    TooLong,
}

impl Rule {
    fn finding(self) -> Finding {
        use Verdict::{Dangerous, Unsure};
        let (rule, verdict, summary) = match self {
            Self::HiddenDownloadRun => {
                ("hidden-download-run", Dangerous, "It hides its real contents, then downloads and runs a program.")
            }
            Self::EncodedRun => ("encoded-run", Unsure, "It runs instructions that were hidden from view."),
            Self::RawAddressRun => {
                ("raw-address-run", Dangerous, "It downloads a program from an unnamed internet address and runs it.")
            }
            Self::DownloadRun => (
                "download-run",
                Unsure,
                "It downloads a script and runs it straight away. Real installers do this too, so check that you trust the website.",
            ),
            Self::ReverseShell => {
                ("reverse-shell", Dangerous, "It gives someone else remote control of this computer.")
            }
            Self::PasswordTheft => {
                ("password-prompt-theft", Dangerous, "It shows a fake password box and uses what you type.")
            }
            Self::PasswordPrompt => {
                ("password-prompt", Unsure, "It asks for a password in a window that does not come from the system.")
            }
            Self::RemoteMshta => (
                "remote-mshta",
                Dangerous,
                "It runs a web page as a program, which is a common way to install malware.",
            ),
            Self::RemoteLibrary => (
                "remote-library",
                Dangerous,
                "It uses a part of Windows to run a program from somewhere else, which is a common way to hide malware.",
            ),
            Self::HiddenWindow => {
                ("hidden-window-download-run", Dangerous, "It downloads and runs a program in a window you cannot see.")
            }
            Self::TooLong => ("too-long", Unsure, "It is too long or too tangled to check fully."),
        };
        Finding { rule: rule.into(), verdict, summary: summary.into() }
    }
}

/// What we know about text flowing through a pipe, variable or file.
#[derive(Clone, Default, Debug)]
struct Data {
    text: Option<String>,
    downloaded: bool,
    decoded: bool,
    raw_address: bool,
}

impl Data {
    fn absorb(&mut self, other: &Self) {
        self.downloaded |= other.downloaded;
        self.decoded |= other.decoded;
        self.raw_address |= other.raw_address;
        if let Some(text) = &other.text {
            self.text.get_or_insert_default().push_str(text);
        }
    }
}

#[derive(Default)]
struct Scope {
    variables: HashMap<String, Data>,
    files: HashMap<String, Data>,
}

#[derive(Default)]
struct Analysis {
    report: Report,
    password_prompt: bool,
    password_used: bool,
    network_seen: bool,
    /// Started without any window by the program in front.
    headless: bool,
}

impl Analysis {
    fn flag(&mut self, rule: Rule) {
        self.report.add(rule.finding());
    }

    fn finish(mut self) -> Report {
        if self.password_prompt {
            self.flag(if self.password_used { Rule::PasswordTheft } else { Rule::PasswordPrompt });
        }
        self.report
    }

    /// Analyses a script and returns what its output would be.
    fn script(&mut self, source: &str, depth: usize) -> Data {
        if depth > MAX_DEPTH {
            self.flag(Rule::TooLong);
            return Data::default();
        }
        let mut result = Data::default();
        // Backslashes and backticks mean different things on Windows, so read such lines both ways.
        let both: &[Dialect] =
            if source.contains(['\\', '`']) { &[Dialect::Posix, Dialect::Windows] } else { &[Dialect::Posix] };
        for dialect in both {
            let mut scope = Scope::default();
            let mut output = Data::default();
            // Output collected inside each open `{ ... }`, so `{ curl x; } | sh` can be followed.
            let mut groups: Vec<Data> = vec![];
            for pipeline in parse(source, *dialect) {
                let mut input = Data::default();
                match pipeline.first().and_then(|c| c.words.first()).map(|w| w.text.as_str()) {
                    Some("{") => groups.push(Data::default()),
                    Some("}") => input = groups.pop().unwrap_or_default(),
                    _ => {}
                }
                let printed = self.pipeline(&pipeline, input, &mut scope, depth);
                groups.last_mut().unwrap_or(&mut output).absorb(&printed);
            }
            if *dialect == Dialect::Posix {
                result = output;
            }
        }
        result
    }

    /// What a word expands to, with everything it was built from.
    fn value(&mut self, word: &Word, scope: &Scope, depth: usize) -> Data {
        let mut data = Data::default();
        if !word.text.is_empty() {
            data.text = Some(word.text.clone());
        }
        for body in &word.substitutions {
            data.absorb(&self.script(body, depth + 1));
        }
        for name in &word.variables {
            if let Some(known) = scope.variables.get(name) {
                data.absorb(known);
            }
        }
        data
    }

    fn pipeline(&mut self, commands: &[Command], input: Data, scope: &mut Scope, depth: usize) -> Data {
        let mut flow = input;
        let mut interactive_shell = false;
        for command in commands {
            let words = self.unwrap_prefixes(&command.words, scope, depth);
            if let Some(word) = &command.stdin {
                flow = self.value(word, scope, depth);
            }
            let Some(first) = words.first() else { continue };
            let name = program_name(&first.text);
            let args: Vec<&str> = words[1..].iter().map(|w| w.text.as_str()).collect();

            if matches!(name.as_str(), "nc" | "ncat" | "netcat") {
                let hands_over = args.iter().any(|a| {
                    a.starts_with("--exec") || a.starts_with("--sh-exec") || short_flag(a, 'e') || short_flag(a, 'c')
                }) && args.iter().any(|a| is_shell(&program_name(a)));
                if hands_over || interactive_shell {
                    self.flag(Rule::ReverseShell);
                }
            }
            if is_shell(&name) {
                interactive_shell |= args.iter().any(|a| short_flag(a, 'i'));
                if command.outputs.iter().any(|o| is_socket(&o.text)) {
                    self.flag(Rule::ReverseShell);
                }
            }
            flow = self.command(&name, words, &args, flow, scope, depth);
            for target in &command.outputs {
                if !target.text.is_empty() && !target.text.chars().all(|c| c.is_ascii_digit()) {
                    scope.files.insert(file_key(&target.text), flow.clone());
                }
            }
        }
        flow
    }

    /// Skips `sudo`, `env X=1` and similar, recording any variables set on the way.
    fn unwrap_prefixes<'w>(&mut self, words: &'w [Word], scope: &mut Scope, depth: usize) -> &'w [Word] {
        let mut rest = words;
        let mut after_prefix = false;
        while let Some(word) = rest.first() {
            if let Some((name, value)) = word.text.split_once('=')
                && !name.is_empty()
                && name.chars().all(|c| c.is_alphanumeric() || c == '_')
            {
                let mut assigned = word.clone();
                assigned.text = value.to_string();
                let data = self.value(&assigned, scope, depth);
                scope.variables.insert(name.to_string(), data);
            } else if PREFIXES.contains(&program_name(&word.text).as_str()) {
                after_prefix = true;
            } else if after_prefix && word.text.starts_with('-') {
                // `sudo -u name` and `xargs -n 1` take a value.
                if matches!(word.text.as_str(), "-u" | "-g" | "-n" | "-I" | "-P" | "-L") && rest.len() > 2 {
                    rest = &rest[1..];
                }
            } else {
                break;
            }
            rest = &rest[1..];
        }
        rest
    }

    fn command(
        &mut self,
        name: &str,
        words: &[Word],
        args: &[&str],
        input: Data,
        scope: &mut Scope,
        depth: usize,
    ) -> Data {
        if name == GROUP {
            return self.value(&Word { text: String::new(), ..words[0].clone() }, scope, depth);
        }
        // The program itself comes from a substitution, variable or tracked file.
        if words[0].text.is_empty() {
            let data = self.value(&words[0], scope, depth);
            self.judge(&data, true, depth);
            return Data::default();
        }
        if let Some(data) = scope.files.get(&file_key(&words[0].text)).cloned() {
            self.judge(&data, true, depth);
        }

        let values: Vec<Data> = words[1..].iter().map(|w| self.value(w, scope, depth)).collect();
        match name {
            "echo" | "printf" => {
                let mut data = Data::default();
                let skip = usize::from(name == "printf" && args.len() > 1 && args[0].contains('%'));
                for (arg, value) in args.iter().zip(&values).skip(skip) {
                    if !(name == "echo" && matches!(*arg, "-n" | "-e" | "-ne" | "-en" | "-E")) {
                        data.absorb(value);
                        data.text.get_or_insert_default().push(' ');
                    }
                }
                if let Some(text) = data.text.as_mut().filter(|t| t.contains('\\')) {
                    let plain = unescape(text);
                    data.decoded |= text.contains("\\x") || text.contains("\\0");
                    *text = plain;
                }
                data
            }
            "curl" | "wget" => self.download(name, args, &values, scope),
            "}" => input,
            "base64" | "openssl" | "xxd" | "gbase64" => decode(name, args, input),
            "cat" | "tee" | "sudo" => {
                let mut data = input;
                for key in args.iter().filter(|a| !a.starts_with('-')).map(|a| file_key(a)) {
                    if name == "tee" {
                        scope.files.insert(key, data.clone());
                    } else if let Some(known) = scope.files.get(&key) {
                        data.absorb(known);
                    }
                }
                data
            }
            "eval" => {
                let mut data = Data::default();
                for value in &values {
                    data.absorb(value);
                    data.text.get_or_insert_default().push(' ');
                }
                self.judge(&data, true, depth);
                Data::default()
            }
            "source" | "." => {
                self.run_file(args, words, &values, scope, true, depth);
                Data::default()
            }
            "mshta" => {
                if args.iter().any(|a| a.to_ascii_lowercase().contains("://") || is_remote_share(a)) {
                    self.flag(Rule::RemoteMshta);
                }
                Data::default()
            }
            "regsvr32" | "rundll32" => {
                let is_remote = |arg: &&str| {
                    let arg = arg.to_ascii_lowercase();
                    let script = arg.strip_prefix("/i:").or_else(|| arg.strip_prefix("-i:"));
                    arg.starts_with("javascript:")
                        || is_remote_share(&arg)
                        || script.is_some_and(|script| script.contains("://") || is_remote_share(script))
                };
                if args.iter().any(is_remote) {
                    self.flag(Rule::RemoteLibrary);
                }
                Data::default()
            }
            "certutil" | "bitsadmin" => {
                if let Some(at) = args.iter().position(|a| a.contains("://")) {
                    self.network_seen = true;
                    let data = Data { downloaded: true, raw_address: is_raw_address(args[at]), ..Data::default() };
                    if let Some(file) = args.get(at + 1) {
                        scope.files.insert(file_key(file), data);
                    }
                }
                Data::default()
            }
            "msiexec" => {
                if let Some(address) = args.iter().find(|a| a.contains("://")) {
                    self.flag(if is_raw_address(address) { Rule::RawAddressRun } else { Rule::DownloadRun });
                }
                Data::default()
            }
            // Both run the rest of the line. `start` takes options and sometimes a title first.
            "start" | "conhost" => {
                let outer = self.headless;
                self.headless |= args.iter().any(|a| a.eq_ignore_ascii_case("--headless"));
                let mut data = Data::default();
                let is_option = |a: &&str| a.is_empty() || a.starts_with('/') || a.starts_with("--") || a.contains(' ');
                if let Some(at) = args.iter().position(|a| !is_option(a)) {
                    data =
                        self.command(&program_name(args[at]), &words[at + 1..], &args[at + 1..], input, scope, depth);
                }
                self.headless = outer;
                data
            }
            "cmd" => {
                if let Some(at) = args.iter().position(|a| matches!(a.to_ascii_lowercase().as_str(), "/c" | "/k")) {
                    let script = match &args[at + 1..] {
                        [whole] => (*whole).to_string(),
                        parts => {
                            let quoted = |a: &&str| if a.contains(' ') { format!("\"{a}\"") } else { (*a).to_string() };
                            parts.iter().map(quoted).collect::<Vec<_>>().join(" ")
                        }
                    };
                    // A caret before a letter changes nothing except how the line looks.
                    self.script(&script.replace('^', ""), depth + 1);
                }
                Data::default()
            }
            "powershell" | "pwsh" => {
                self.powershell_program(args, depth);
                Data::default()
            }
            "dscl" => {
                self.password_used |= args.iter().any(|a| a.contains("authonly"));
                Data::default()
            }
            _ if is_shell(name) || INTERPRETERS.contains(&name) => {
                self.interpreter(name, words, args, &values, input, scope, depth);
                Data::default()
            }
            // Unknown filters may change the text, but not where it came from.
            _ => Data { text: None, ..input },
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn interpreter(
        &mut self,
        name: &str,
        words: &[Word],
        args: &[&str],
        values: &[Data],
        input: Data,
        scope: &Scope,
        depth: usize,
    ) {
        let shell = is_shell(name);
        if name == "osascript" {
            let text =
                args.join(" ").to_ascii_lowercase() + &input.text.clone().unwrap_or_default().to_ascii_lowercase();
            if text.contains("display dialog") && text.contains("hidden answer") {
                self.password_prompt = true;
                self.password_used |= text.contains("authonly") || text.contains("curl ");
            }
        }
        let inline =
            args.iter().position(|a| if shell { short_flag(a, 'c') } else { matches!(*a, "-c" | "-e" | "-r") });
        if let Some(at) = inline {
            if let Some(value) = values.get(at + 1) {
                self.judge(value, shell, depth);
                if let Some(code) = value.text.as_deref().filter(|_| !shell) {
                    self.embedded_commands(code, depth);
                }
            }
            return;
        }
        let reads_file = args.iter().enumerate().any(|(i, a)| {
            (!a.starts_with('-') && !a.is_empty()) || *a == "-m" || !words[i + 1].substitutions.is_empty()
        });
        let forced_stdin = args.iter().any(|a| *a == "-" || (shell && *a == "-s"));
        if reads_file && !forced_stdin {
            self.run_file(args, words, values, scope, shell, depth);
        } else {
            self.judge(&input, shell, depth);
        }
    }

    /// Finds shell commands launched from another language, such as `os.system('...')`.
    fn embedded_commands(&mut self, code: &str, depth: usize) {
        const LAUNCHERS: &[&str] = &["do shell script", "system(", "popen(", "subprocess.", "exec(", "execsync("];
        let lower = code.to_ascii_lowercase();
        if !LAUNCHERS.iter().any(|launcher| lower.contains(launcher)) {
            return;
        }
        let mut rest = code;
        while let Some(start) = rest.find(['"', '\'']) {
            let quote = if rest[start..].starts_with('"') { '"' } else { '\'' };
            let body = &rest[start + 1..];
            let end = body.find(quote).unwrap_or(body.len());
            self.script(&body[..end], depth + 1);
            rest = body.get(end + 1..).unwrap_or_default();
        }
    }

    /// Runs a script given as a path or as `<(...)`.
    fn run_file(&mut self, args: &[&str], words: &[Word], values: &[Data], scope: &Scope, shell: bool, depth: usize) {
        for (i, arg) in args.iter().enumerate() {
            if !words[i + 1].substitutions.is_empty() {
                self.judge(&values[i], shell, depth);
            } else if let Some(data) = scope.files.get(&file_key(arg)).cloned() {
                self.judge(&data, shell, depth);
            }
        }
    }

    /// Text is about to be executed. Decide what that means given its origin.
    fn judge(&mut self, data: &Data, shell: bool, depth: usize) {
        let outer = std::mem::take(&mut self.network_seen);
        if let Some(text) = data.text.as_deref().filter(|t| shell && !t.trim().is_empty()) {
            self.script(text, depth + 1);
        }
        let inner_network = std::mem::replace(&mut self.network_seen, outer);
        self.network_seen |= inner_network;

        if data.decoded && (data.downloaded || inner_network) {
            self.flag(Rule::HiddenDownloadRun);
        } else if data.downloaded && data.raw_address {
            self.flag(Rule::RawAddressRun);
        } else if data.downloaded {
            self.flag(Rule::DownloadRun);
        } else if data.decoded {
            self.flag(Rule::EncodedRun);
        }
    }

    fn download(&mut self, name: &str, args: &[&str], values: &[Data], scope: &mut Scope) -> Data {
        self.network_seen = true;
        let mut data = Data { downloaded: true, ..Data::default() };
        for value in values {
            data.decoded |= value.decoded;
            data.raw_address |= value.text.as_deref().is_some_and(|t| is_raw_address(t.trim()));
        }
        self.password_used |= args.iter().any(|a| {
            short_flag(a, 'd') || short_flag(a, 'F') || short_flag(a, 'T') || a.starts_with("--data") || *a == "--form"
        });
        if name == "wget" {
            // Without -O, wget saves under the last part of the address.
            for url in args.iter().filter(|a| !a.starts_with('-')) {
                if let Some(file) = url.rsplit('/').next().filter(|f| !f.is_empty()) {
                    scope.files.insert(file_key(file), data.clone());
                }
            }
        }
        for (i, arg) in args.iter().enumerate() {
            let next = args.get(i + 1).copied();
            let target = if matches!(*arg, "--output" | "--output-document") || short_flag(arg, 'o') {
                next
            } else if short_flag(arg, 'O') {
                match next {
                    // wget -O FILE, but curl -O URL keeps the remote name.
                    Some(value) if value.contains("://") => value.rsplit('/').next(),
                    other => other,
                }
            } else {
                None
            };
            if let Some(target) = target.filter(|t| !t.is_empty() && *t != "-") {
                scope.files.insert(file_key(target), data.clone());
            }
        }
        data
    }

    fn powershell_program(&mut self, args: &[&str], depth: usize) {
        let (mut hidden, mut encoded, mut script) = (self.headless, false, String::new());
        let mut unreadable = false;
        let mut i = 0;
        while i < args.len() {
            let flag = args[i].to_ascii_lowercase().replacen('/', "-", 1);
            let next = args.get(i + 1).copied().unwrap_or_default();
            if flag.len() > 1 && "-windowstyle".starts_with(&flag) {
                hidden |= next == "1" || (!next.is_empty() && "hidden".starts_with(&next.to_ascii_lowercase()));
                i += 1;
            } else if flag == "-ec" || (flag.len() > 1 && "-encodedcommand".starts_with(&flag)) {
                encoded = true;
                script = decode_base64(next).map(|b| utf16le(&b)).unwrap_or_default();
                unreadable = script.trim().is_empty();
                i += 1;
            } else if flag.len() > 1 && ("-executionpolicy".starts_with(&flag) || flag == "-ep") {
                i += 1;
            } else if flag.len() > 1 && "-file".starts_with(&flag) {
                if is_remote_share(next) {
                    self.flag(Rule::RemoteLibrary);
                }
                return;
            } else if flag.len() > 1 && "-command".starts_with(&flag) {
                script = args[i + 1..].join(" ");
                break;
            } else if !flag.starts_with('-') {
                script = args[i..].join(" ");
                break;
            }
            i += 1;
        }
        if unreadable {
            self.flag(Rule::EncodedRun);
        }
        self.powershell(&script, &script, encoded, hidden);
        self.script(&script, depth + 1);
    }

    /// `words` is the part of `script` to search for commands; addresses come from `script`.
    fn powershell(&mut self, script: &str, words: &str, encoded: bool, hidden: bool) {
        // A backtick before a letter changes nothing except how the line looks.
        let words = &words.replace('`', "");
        let downloads = has_word(words, PS_DOWNLOAD);
        let interprets = has_word(words, PS_INTERPRET) || words.to_ascii_lowercase().contains("[scriptblock]::create");
        let runs = interprets || has_word(words, PS_RUN);
        let decoded = encoded || has_word(words, &["frombase64string"]);
        if downloads && runs {
            let raw = script
                .split(|c: char| c.is_whitespace() || matches!(c, '\'' | '"' | '(' | ')'))
                .any(|part| part.contains("://") && is_raw_address(part));
            self.flag(if decoded {
                Rule::HiddenDownloadRun
            } else if hidden {
                Rule::HiddenWindow
            } else if raw {
                Rule::RawAddressRun
            } else {
                Rule::DownloadRun
            });
        } else if decoded && interprets {
            self.flag(Rule::EncodedRun);
        }
    }
}

/// Run text as commands.
const PS_INTERPRET: &[&str] = &["iex", "invoke-expression"];
/// Run text or a file.
const PS_RUN: &[&str] = &["iex", "invoke-expression", "start-process", "saps", "invoke-item"];
const PS_DOWNLOAD: &[&str] = &[
    "iwr",
    "irm",
    "invoke-webrequest",
    "invoke-restmethod",
    "start-bitstransfer",
    "downloadstring",
    "downloaddata",
    "downloadfile",
    "curl",
    "wget",
];

fn has_word(text: &str, wanted: &[&str]) -> bool {
    text.split(|c: char| !(c.is_alphanumeric() || c == '-' || c == '_'))
        .any(|word| wanted.iter().any(|w| word.eq_ignore_ascii_case(w)))
}

/// Drops quoted text and comments, so a message about an attack is not mistaken for one.
fn without_quotes(line: &str) -> String {
    let (mut quote, mut out) = (None, String::new());
    for c in line.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            Some('#') if c == '\n' => quote = None,
            Some(_) => {}
            None if matches!(c, '\'' | '"' | '#') => quote = Some(c),
            None => out.push(c),
        }
    }
    out
}

fn program_name(text: &str) -> String {
    let name = text.rsplit(['/', '\\']).next().unwrap_or_default().trim_start_matches('-').to_ascii_lowercase();
    name.strip_suffix(".exe").map(str::to_string).unwrap_or(name)
}

fn is_shell(name: &str) -> bool {
    SHELLS.contains(&name)
}

fn is_socket(target: &str) -> bool {
    target.starts_with("/dev/tcp/") || target.starts_with("/dev/udp/")
}

/// True for `-c`, and for `c` bundled as in `-lc`.
fn short_flag(arg: &str, flag: char) -> bool {
    arg.strip_prefix('-').is_some_and(|rest| {
        !rest.starts_with('-') && rest.chars().all(|c| c.is_ascii_alphabetic()) && rest.contains(flag)
    })
}

fn file_key(path: &str) -> String {
    path.strip_prefix("./").or_else(|| path.strip_prefix(".\\")).unwrap_or(path).to_string()
}

/// A Windows path to a computer on the internet, as in `\\203.0.113.5@80\share`.
/// Ordinary shared folders do not count.
fn is_remote_share(path: &str) -> bool {
    let host = path.strip_prefix(r"\\").and_then(|rest| rest.split('\\').next());
    host.is_some_and(|host| host.contains('@') || is_raw_address(host))
}

fn decode(name: &str, args: &[&str], mut input: Data) -> Data {
    let decoding = match name {
        "xxd" => args.iter().any(|a| short_flag(a, 'r')),
        "openssl" => args.contains(&"-d"),
        _ => args.iter().any(|a| *a == "--decode" || short_flag(a, 'd') || short_flag(a, 'D')),
    };
    if !decoding {
        return Data { text: None, ..input };
    }
    input.decoded = true;
    input.text = match name {
        "xxd" => None,
        _ => input.text.as_deref().and_then(decode_base64).map(|b| String::from_utf8_lossy(&b).into_owned()),
    };
    input
}

fn decode_base64(text: &str) -> Option<Vec<u8>> {
    let config = GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true);
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    GeneralPurpose::new(&alphabet::STANDARD, config)
        .decode(&compact)
        .or_else(|_| GeneralPurpose::new(&alphabet::URL_SAFE, config).decode(&compact))
        .ok()
}

fn utf16le(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes.as_chunks::<2>().0.iter().map(|pair| u16::from_le_bytes(*pair)).collect();
    String::from_utf16_lossy(&units)
}

/// True when an address uses a public number instead of a name. Home and office networks are excluded.
fn is_raw_address(url: &str) -> bool {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = authority.rsplit('@').next().unwrap_or_default();
    if let Some(v6) = host.strip_prefix('[').and_then(|h| h.split(']').next()) {
        return v6.parse::<Ipv6Addr>().is_ok_and(|ip| {
            !(ip.is_loopback() || ip.is_unique_local() || ip.is_unicast_link_local() || ip.is_unspecified())
        });
    }
    let host = host.split(':').next().unwrap_or_default();
    let number = match host.strip_prefix("0x") {
        Some(hex) => u32::from_str_radix(hex, 16).ok(),
        // A bare number is only an address when it is written as one.
        None if url.contains("://") => host.parse::<u32>().ok(),
        None => None,
    };
    let Some(ip) = host.parse::<Ipv4Addr>().ok().or_else(|| number.map(Ipv4Addr::from)) else {
        return false;
    };
    let shared = ip.octets()[0] == 100 && (64..128).contains(&ip.octets()[1]);
    !(ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_unspecified() || shared)
}
