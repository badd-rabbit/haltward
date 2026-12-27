//! The few parts of a DNS message Haltward needs. Everything else passes through untouched.

pub const HEADER: usize = 12;
pub const DOES_NOT_EXIST: u8 = 3;
pub const SERVER_FAILED: u8 = 2;
pub const REFUSED: u8 = 5;
pub const NOT_UNDERSTOOD: u8 = 1;
/// Answered by Haltward itself, so the watchdog can tell it apart from any other resolver.
pub const HEALTH: &str = "health.haltward.invalid";
const HEALTH_ANSWER: [u8; 4] = [127, 0, 0, 53];

pub struct Question {
    pub name: String,
    /// Where the question ends in the message.
    pub end: usize,
}

/// Reads the single question of an ordinary query.
pub fn question(message: &[u8]) -> Option<Question> {
    let is_ordinary = message.len() > HEADER && message[2] & 0xF8 == 0 && message[4..6] == [0, 1];
    if !is_ordinary {
        return None;
    }
    let mut at = HEADER;
    let mut name = String::new();
    loop {
        let length = usize::from(*message.get(at)?);
        at += 1;
        if length == 0 {
            break;
        }
        // Longer values are pointers, which a question never needs.
        if length > 63 || name.len() + length > 253 {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        // A dot inside a label must not look like a separator.
        name.extend(message.get(at..at + length)?.iter().map(|b| match b {
            b'.' | 0..=32 | 127.. => '?',
            b => char::from(b.to_ascii_lowercase()),
        }));
        at += length;
    }
    let end = at + 4;
    (message.len() >= end).then_some(Question { name, end })
}

/// An answer with no records.
pub fn reply(query: &[u8], end: usize, code: u8) -> Vec<u8> {
    let mut reply = query[..end.min(query.len())].to_vec();
    // Answer, keep "recursion wanted", say recursion is available.
    reply[2] = 0x80 | (query[2] & 0x01);
    reply[3] = 0x80 | code;
    reply[4..HEADER].copy_from_slice(&[0, u8::from(end > HEADER), 0, 0, 0, 0, 0, 0]);
    reply
}

pub fn health_reply(query: &[u8], end: usize) -> Vec<u8> {
    let mut reply = reply(query, end, 0);
    reply[7] = 1;
    // Name (pointer to the question), type A, class IN, no caching, 4 bytes.
    reply.extend([0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4]);
    reply.extend(HEALTH_ANSWER);
    reply
}

pub fn is_health_reply(reply: &[u8]) -> bool {
    reply.len() > HEADER && reply[2] & 0x80 != 0 && reply.ends_with(&HEALTH_ANSWER)
}

/// True if `answer` really belongs to `query`. Guards against forged answers.
pub fn answers(query: &[u8], end: usize, answer: &[u8]) -> bool {
    answer.len() >= HEADER
        && answer[..2] == query[..2]
        && answer[2] & 0x80 != 0
        // Some servers leave out the question when they report an error.
        && (answer[4..6] == [0, 0] && answer[3] & 0x0F != 0
            || answer.get(HEADER..end).is_some_and(|q| q.eq_ignore_ascii_case(&query[HEADER..end])))
}

pub fn code(answer: &[u8]) -> u8 {
    answer[3] & 0x0F
}

pub fn query(id: [u8; 2], name: &str, kind: u8) -> Vec<u8> {
    let mut query = vec![id[0], id[1], 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.').filter(|l| !l.is_empty()) {
        query.push(u8::try_from(label.len()).unwrap_or(63));
        query.extend(label.bytes().take(63));
    }
    query.extend([0, 0, kind, 0, 1]);
    query
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn questions_are_read_and_broken_ones_refused() {
        let good = query([1, 2], "WWW.Evil.Test", 1);
        let parsed = question(&good).unwrap();
        assert_eq!((parsed.name.as_str(), parsed.end), ("www.evil.test", good.len()));
        assert_eq!(question(&query([1, 2], "", 2)).unwrap().name, "");
        for cut in 0..good.len() {
            assert!(question(&good[..cut]).is_none(), "{cut}");
        }
        let mut looping = good.clone();
        looping[HEADER] = 0xC0;
        assert!(question(&looping).is_none());
        let mut dotted = good.clone();
        dotted[HEADER + 2] = b'.';
        assert_eq!(question(&dotted).unwrap().name, "w?w.evil.test");
        let mut answer = good;
        answer[2] |= 0x80;
        assert!(question(&answer).is_none());
    }

    #[test]
    fn an_answer_must_match_its_question() {
        let asked = query([1, 2], "good.test", 1);
        let answer = reply(&asked, asked.len(), 0);
        assert!(answers(&asked, asked.len(), &answer));
        let other = query([1, 2], "evil.test", 1);
        assert!(!answers(&asked, asked.len(), &reply(&other, other.len(), 0)));
        let wrong_id = query([9, 2], "good.test", 1);
        assert!(!answers(&asked, asked.len(), &reply(&wrong_id, wrong_id.len(), 0)));
        assert!(!answers(&asked, asked.len(), &asked));
        assert!(is_health_reply(&health_reply(&asked, asked.len())));
        assert!(!is_health_reply(&answer));
    }
}
