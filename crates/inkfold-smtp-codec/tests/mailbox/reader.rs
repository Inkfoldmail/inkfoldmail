//! Runs the parser, and reads a path a second time from the grammar in another way. The fuzz target uses
//! this too.

use inkfold_smtp_codec::{Budget, COMMAND_LINE, MailboxError, mailbox};

/// The local part and the domain.
pub type Halves = (Vec<u8>, Vec<u8>);

/// What the parser says, with a budget that just covers the path and a `room` full of other bytes.
pub fn run(path: &[u8]) -> Result<Halves, MailboxError> {
    let mut room = [0xee; COMMAND_LINE];
    let mut budget = Budget::new(path.len());
    let halves = mailbox(path, &mut room, &mut budget)
        .map(|mailbox| (mailbox.local.to_vec(), mailbox.domain.to_vec()));
    let refused = halves == Err(MailboxError::OverBudget);
    assert_eq!(budget.remaining(), if refused { path.len() } else { 0 });
    halves
}

/// The same from the grammar: every `@` is tried as the one between the halves, and one at most may fit.
pub fn expected(path: &[u8]) -> Result<Halves, MailboxError> {
    if path.len() > 512 {
        return Err(MailboxError::OverBudget);
    }
    if path.iter().any(|byte| *byte > 0x7f) {
        return Err(MailboxError::NotAscii);
    }
    let mut found = path
        .iter()
        .enumerate()
        .filter(|(_, byte)| **byte == b'@')
        .filter_map(|(at, _)| {
            let domain = std::str::from_utf8(&path[at + 1..]).ok()?;
            is_domain(domain).then_some((local(&path[..at])?, domain.into()))
        });
    let halves = found.next().ok_or(MailboxError::Syntax);
    assert!(found.next().is_none(), "two ways to read one path");
    halves
}

fn local(text: &[u8]) -> Option<Vec<u8>> {
    // The numbers of the card's rule 5, and 46, the dot.
    let atext_or_dot =
        |byte: &u8| matches!(byte, 33 | 35..=39 | 42..=43 | 45..=57 | 61 | 63 | 65..=90 | 94..=126);
    if !text.is_empty() && text.iter().all(atext_or_dot) {
        return Some(text.to_vec());
    }
    let inside = text.strip_prefix(b"\"")?.strip_suffix(b"\"")?;
    let mut bytes = Vec::new();
    let mut escaped = false;
    for byte in inside {
        match (escaped, byte) {
            (_, 0..=31 | 127..) | (false, b'"') => return None,
            (false, b'\\') => escaped = true,
            _ => {
                bytes.push(*byte);
                escaped = false;
            }
        }
    }
    (!escaped).then_some(bytes)
}

fn is_domain(text: &str) -> bool {
    let only = |text: &str, more: &str| {
        text.chars()
            .all(|c| c.is_ascii_alphanumeric() || more.contains(c))
    };
    if text.starts_with('[') {
        return text.len() > 2 && text.ends_with(']') && only(&text[1..text.len() - 1], ".:-");
    }
    let dots_apart = !text.starts_with('.') && !text.ends_with('.') && !text.contains("..");
    !text.is_empty() && dots_apart && only(text, ".-")
}
