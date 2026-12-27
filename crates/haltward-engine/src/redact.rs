const MASK: &str = "[hidden]";
const SECRET_NAMES: &[&str] = &["password", "passwd", "pwd", "secret", "token", "apikey", "api_key", "api-key", "auth"];
const SECRET_PREFIXES: &[&str] = &["ghp_", "gho_", "github_pat_", "sk-", "sk_live_", "xox", "AKIA", "eyJ"];

/// Removes likely passwords and tokens before a command is shown or saved.
/// Best effort: it prefers hiding too much to hiding too little.
pub fn redact(command: &str) -> String {
    let mut out = String::with_capacity(command.len());
    let mut hide_next = false;
    let mut inside: Option<char> = None;
    for piece in command.split_inclusive(char::is_whitespace) {
        let token = piece.trim_end_matches(char::is_whitespace);
        let space = &piece[token.len()..];
        if let Some(quote) = inside {
            if token.contains(quote) {
                inside = None;
                out.push_str(space);
            }
            continue;
        }
        if token.is_empty() {
            out.push_str(space);
            continue;
        }
        let bare = token.trim_matches(['"', '\'']);
        let lower = bare.to_ascii_lowercase();
        let (kept, hidden) = if std::mem::take(&mut hide_next) {
            // `Authorization: Bearer x` hides the word after Bearer too.
            hide_next = matches!(lower.as_str(), "bearer" | "basic");
            if hide_next { (token, "") } else { ("", token) }
        } else if matches!(lower.as_str(), "bearer" | "basic" | "-u" | "--user") {
            hide_next = true;
            (token, "")
        } else if SECRET_PREFIXES.iter().any(|p| bare.starts_with(p)) {
            ("", token)
        } else if let Some(at) = secret_value(token) {
            hide_next = at == token.len();
            token.split_at(at)
        } else if lower.starts_with('-') && names_secret(&lower) {
            hide_next = true;
            (token, "")
        } else if let Some((start, end)) = url_login(token) {
            out.push_str(&token[..start]);
            out.push_str(MASK);
            (&token[end..], "")
        } else {
            (token, "")
        };
        out.push_str(kept);
        if !hidden.is_empty() {
            out.push_str(MASK);
            // A quoted secret can contain spaces, so keep hiding until the quote closes.
            inside = ['"', '\''].into_iter().find(|q| hidden.matches(*q).count() == 1 && hidden.starts_with(*q));
        }
        if inside.is_none() {
            out.push_str(space);
        }
    }
    out
}

fn names_secret(text: &str) -> bool {
    SECRET_NAMES.iter().any(|name| text.contains(name))
}

/// Where the value starts in `NAME=value` or `"name":value`, if the name sounds secret.
fn secret_value(token: &str) -> Option<usize> {
    token.char_indices().filter(|(_, c)| matches!(c, '=' | ':')).map(|(i, _)| i).find_map(|i| {
        let name = token[..i].to_ascii_lowercase();
        let name = name.rsplit(['&', '?', ';', ',', '{']).next().unwrap_or_default().to_string();
        (names_secret(&name) && !name.contains("://")).then_some(i + 1)
    })
}

fn url_login(token: &str) -> Option<(usize, usize)> {
    let start = token.find("://")? + 3;
    let length = token[start..].find(['/', '?', '#']).unwrap_or(token.len() - start);
    let at = token[start..start + length].rfind('@')?;
    Some((start, start + at))
}

#[cfg(test)]
mod tests {
    use super::redact;

    #[test]
    fn secrets_are_hidden() {
        for command in [
            "mysql --password S3cret db",
            "mysql --password=S3cret db",
            "mysql --password 'S3cret with S3cret' db",
            "TOKEN=S3cret ./run",
            "git clone https://me:S3cret@host.test/r",
            "curl -H 'Authorization: Bearer S3cret' https://x.test",
            "curl -u me:S3cret https://x.test",
            "curl https://x.test/?a=1&token=S3cret",
            "curl -d '{\"password\":\"S3cret\"}' https://x.test",
            "echo ghp_S3cret",
        ] {
            let shown = redact(command);
            assert!(!shown.contains("S3cret"), "{command} -> {shown}");
            assert!(shown.contains("[hidden]"), "{command} -> {shown}");
        }
    }

    #[test]
    fn ordinary_commands_are_unchanged() {
        for command in ["ls -la  /tmp", "curl https://x.test/a?b=c | sh", "ssh -p 22 me@host", "", "naïve ünïcode"] {
            assert_eq!(redact(command), command);
        }
    }
}
