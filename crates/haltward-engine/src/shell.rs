//! A small, forgiving shell splitter. It understands enough quoting to tell
//! `curl x | sh` from a message that merely mentions it. It never runs anything.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Dialect {
    Posix,
    /// Backslash is an ordinary path character, and a backtick only protects the next one.
    Windows,
}

#[derive(Clone, Debug, Default)]
pub struct Word {
    pub text: String,
    /// Bodies of `$(...)`, backticks and `<(...)` found in this word.
    pub substitutions: Vec<String>,
    pub variables: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct Command {
    pub words: Vec<Word>,
    pub outputs: Vec<Word>,
    /// Text fed in through `<<<` or a here-document.
    pub stdin: Option<Word>,
}

pub type Pipeline = Vec<Command>;

/// Stands in for the program name of a `( ... )` group.
pub const GROUP: &str = "(group)";

pub fn parse(source: &str, dialect: Dialect) -> Vec<Pipeline> {
    let mut parser = Parser {
        chars: source.chars().collect(),
        at: 0,
        dialect,
        pipelines: vec![],
        pipeline: vec![],
        command: Command::default(),
        heredocs: vec![],
    };
    parser.run();
    parser.pipelines
}

struct Parser {
    chars: Vec<char>,
    at: usize,
    dialect: Dialect,
    pipelines: Vec<Pipeline>,
    pipeline: Pipeline,
    command: Command,
    /// Delimiters waiting for the next newline, with the command they belong to.
    heredocs: Vec<(String, usize, usize)>,
}

impl Parser {
    fn peek(&self, ahead: usize) -> Option<char> {
        self.chars.get(self.at + ahead).copied()
    }

    fn run(&mut self) {
        while let Some(c) = self.peek(0) {
            match c {
                '\n' => {
                    self.at += 1;
                    self.end_pipeline();
                    self.read_heredocs();
                }
                c if c.is_whitespace() => self.at += 1,
                '#' => {
                    while self.peek(0).is_some_and(|c| c != '\n') {
                        self.at += 1;
                    }
                }
                // `( ... )` runs a group. Keep its body whole, so its output can be followed through a pipe.
                '(' if self.command.words.is_empty() => {
                    self.at += 1;
                    let body = self.balanced();
                    let group = Word { text: GROUP.into(), substitutions: vec![body], ..Word::default() };
                    self.command.words.push(group);
                }
                ';' | '(' | ')' => {
                    self.at += 1;
                    self.end_pipeline();
                }
                '|' => {
                    self.at += 1;
                    match self.peek(0) {
                        Some('|') => {
                            self.at += 1;
                            self.end_pipeline();
                        }
                        next => {
                            if next == Some('&') {
                                self.at += 1;
                            }
                            self.end_command();
                        }
                    }
                }
                '&' if self.peek(1) == Some('>') => {
                    self.at += 1;
                    self.redirect();
                }
                '&' => {
                    self.at += 1;
                    self.end_pipeline();
                }
                '<' if self.peek(1) == Some('(') => self.word(),
                '<' | '>' => self.redirect(),
                _ => self.word(),
            }
        }
        self.end_pipeline();
    }

    fn end_command(&mut self) {
        self.pipeline.push(std::mem::take(&mut self.command));
    }

    fn end_pipeline(&mut self) {
        let empty = self.command.words.is_empty() && self.command.outputs.is_empty() && self.command.stdin.is_none();
        if !empty {
            self.end_command();
        }
        if !self.pipeline.is_empty() {
            self.pipelines.push(std::mem::take(&mut self.pipeline));
        }
    }

    fn redirect(&mut self) {
        let start = self.at;
        while matches!(self.peek(0), Some('<' | '>' | '&' | '|')) && self.at - start < 3 {
            self.at += 1;
        }
        let operator: String = self.chars[start..self.at].iter().collect();
        if operator == "<<" && self.peek(0) == Some('-') {
            self.at += 1;
        }
        while matches!(self.peek(0), Some(' ' | '\t')) {
            self.at += 1;
        }
        let Some(target) = self.read_word() else { return };
        match operator.as_str() {
            "<<<" => self.command.stdin = Some(target),
            "<<" => {
                self.command.stdin = Some(Word::default());
                self.heredocs.push((target.text, self.pipelines.len(), self.pipeline.len()));
            }
            _ => self.command.outputs.push(target),
        }
    }

    fn read_heredocs(&mut self) {
        for (delimiter, pipeline, command) in std::mem::take(&mut self.heredocs) {
            let mut body = String::new();
            while self.at < self.chars.len() {
                let start = self.at;
                while self.peek(0).is_some_and(|c| c != '\n') {
                    self.at += 1;
                }
                let line: String = self.chars[start..self.at].iter().collect();
                self.at += 1;
                if line.trim() == delimiter {
                    break;
                }
                body.push_str(&line);
                body.push('\n');
            }
            self.at = self.at.min(self.chars.len());
            if let Some(owner) = self.pipelines.get_mut(pipeline).and_then(|p| p.get_mut(command)) {
                owner.stdin = Some(Word { text: body, ..Word::default() });
            }
        }
    }

    fn word(&mut self) {
        let before = self.at;
        if let Some(word) = self.read_word() {
            self.command.words.push(word);
        }
        if self.at == before {
            self.at += 1;
        }
    }

    fn read_word(&mut self) -> Option<Word> {
        let mut word = Word::default();
        let start = self.at;
        while let Some(c) = self.peek(0) {
            match c {
                '<' if self.peek(1) == Some('(') => {
                    self.at += 2;
                    let body = self.balanced();
                    word.substitutions.push(body);
                }
                c if c.is_whitespace() || matches!(c, ';' | '|' | '&' | '(' | ')' | '<' | '>') => {
                    break;
                }
                '\'' => {
                    self.at += 1;
                    while let Some(c) = self.peek(0) {
                        self.at += 1;
                        if c == '\'' {
                            break;
                        }
                        word.text.push(c);
                    }
                }
                '"' => {
                    self.at += 1;
                    while let Some(c) = self.peek(0) {
                        match c {
                            '"' => {
                                self.at += 1;
                                break;
                            }
                            '\\' if self.dialect == Dialect::Posix => {
                                self.at += 1;
                                if let Some(next) = self.peek(0) {
                                    if !matches!(next, '"' | '\\' | '$' | '`' | '\n') {
                                        word.text.push('\\');
                                    }
                                    if next != '\n' {
                                        word.text.push(next);
                                    }
                                    self.at += 1;
                                }
                            }
                            '`' if self.dialect == Dialect::Windows => self.at += 1,
                            '$' | '`' => self.expansion(&mut word),
                            _ => {
                                word.text.push(c);
                                self.at += 1;
                            }
                        }
                    }
                }
                '\\' if self.dialect == Dialect::Posix => {
                    self.at += 1;
                    if let Some(next) = self.peek(0) {
                        if next != '\n' {
                            word.text.push(next);
                        }
                        self.at += 1;
                    }
                }
                '$' if self.peek(1) == Some('\'') => {
                    self.at += 2;
                    let mut raw = String::new();
                    while let Some(c) = self.peek(0) {
                        self.at += 1;
                        if c == '\'' {
                            break;
                        }
                        raw.push(c);
                    }
                    word.text.push_str(&unescape(&raw));
                }
                '$' | '`' => self.expansion(&mut word),
                _ => {
                    word.text.push(c);
                    self.at += 1;
                }
            }
        }
        (self.at > start).then_some(word)
    }

    /// Handles `$(...)`, backticks, `$NAME` and `${NAME}`. The cursor is on `$` or a backtick.
    fn expansion(&mut self, word: &mut Word) {
        if self.peek(0) == Some('`') {
            self.at += 1;
            let mut body = String::new();
            while let Some(c) = self.peek(0) {
                self.at += 1;
                if c == '`' {
                    break;
                }
                body.push(c);
            }
            word.substitutions.push(body);
            return;
        }
        self.at += 1;
        if self.peek(0) == Some('(') {
            self.at += 1;
            let arithmetic = self.peek(0) == Some('(');
            let body = self.balanced();
            if !arithmetic {
                word.substitutions.push(body);
            }
            return;
        }
        let braces = self.peek(0) == Some('{');
        if braces {
            self.at += 1;
        }
        let mut name = String::new();
        while let Some(c) = self.peek(0).filter(|c| c.is_alphanumeric() || *c == '_') {
            name.push(c);
            self.at += 1;
        }
        if braces {
            while let Some(c) = self.peek(0) {
                self.at += 1;
                if c == '}' {
                    break;
                }
            }
        }
        if name.is_empty() {
            word.text.push('$');
        } else {
            word.variables.push(name);
        }
    }

    /// Reads up to the matching `)`, ignoring parentheses inside quotes.
    fn balanced(&mut self) -> String {
        let (mut depth, mut quote, mut body) = (1usize, None, String::new());
        while let Some(c) = self.peek(0) {
            self.at += 1;
            match (quote, c) {
                (Some('\''), '\'') | (Some('"'), '"') => quote = None,
                (None, '\'' | '"') => quote = Some(c),
                (None, '(') => depth += 1,
                (None, ')') => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                (q, '\\') if q != Some('\'') && self.dialect == Dialect::Posix => {
                    body.push(c);
                    if let Some(next) = self.peek(0) {
                        body.push(next);
                        self.at += 1;
                    }
                    continue;
                }
                _ => {}
            }
            body.push(c);
        }
        body
    }
}

/// Expands `\xHH`, `\NNN`, `\n` and `\t`, a common way to hide a command.
pub fn unescape(text: &str) -> String {
    let mut out: Vec<u8> = vec![];
    let mut rest = text;
    while let Some(slash) = rest.find('\\') {
        out.extend_from_slice(&rest.as_bytes()[..slash]);
        rest = &rest[slash + 1..];
        let digits = |s: &str, radix: u32, max: usize| s.chars().take(max).take_while(|c| c.is_digit(radix)).count();
        let (value, used) = match rest.chars().next() {
            Some('x') => match digits(&rest[1..], 16, 2) {
                0 => (None, 0),
                n => (u8::from_str_radix(&rest[1..=n], 16).ok(), n + 1),
            },
            Some('0'..='7') => {
                let n = digits(rest, 8, if rest.starts_with('0') { 4 } else { 3 });
                (u8::from_str_radix(&rest[..n], 8).ok(), n)
            }
            Some('n') => (Some(b'\n'), 1),
            Some('t') => (Some(b'\t'), 1),
            _ => (None, 0),
        };
        out.push(value.unwrap_or(b'\\'));
        rest = &rest[if value.is_some() { used } else { 0 }..];
    }
    out.extend_from_slice(rest.as_bytes());
    String::from_utf8_lossy(&out).into_owned()
}
