//! Text from outside, made fit for people to read.

const LONGEST: usize = 300;

/// Removes control characters, so a hostile file name cannot rewrite the screen.
pub fn safe(text: &str) -> String {
    let hidden = |c: &char| {
        c.is_control() || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    };
    let mut out: String = text.chars().take(LONGEST).map(|c| if hidden(&c) { '·' } else { c }).collect();
    if text.chars().nth(LONGEST).is_some() {
        out.push('…');
    }
    out
}
