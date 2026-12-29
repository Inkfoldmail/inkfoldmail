//! Operation 3: the `Authentication-Results` field (RFC 8601).
//!
//! We write every entry. The library's writer takes only its own results, writes the whole sender
//! address, and does not clean the server's name.

use crate::budget::TextLimits;
use crate::results::{DmarcResult, Name, Results};
use std::fmt;

/// Why no header was written, or no search was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderRefused {
    /// The server's identifier is empty, or has something else than letters, digits, "." and "-".
    Identifier,
    /// The header would go over the budget.
    Budget,
    /// The header block is not clean: a bare CR or LF, a line that belongs to no field, or no line end.
    Block,
}

impl fmt::Display for HeaderRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Identifier => "the server identifier cannot stand in a header",
            Self::Budget => "the results do not fit in the header budget",
            Self::Block => "the header block cannot be read",
        })
    }
}

impl std::error::Error for HeaderRefused {}

pub(crate) fn is_identifier(identifier: &str) -> bool {
    !identifier.is_empty()
        && identifier
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-".contains(&byte))
}

/// Writes the field, its name and its last line end included. `identifier` names this server.
///
/// # Errors
///
/// When the identifier could break the header, or the budget is too small.
pub fn write_header(
    results: &Results,
    identifier: &str,
    limits: TextLimits,
) -> Result<String, HeaderRefused> {
    if !is_identifier(identifier) {
        return Err(HeaderRefused::Identifier);
    }
    if results.dkim.len().saturating_add(3) > limits.items {
        return Err(HeaderRefused::Budget);
    }
    let mut header = format!("Authentication-Results: {identifier}");
    entry(&mut header, "spf", results.spf.result.word());
    property(&mut header, "smtp.mailfrom", &results.spf.domain);
    for dkim in &results.dkim {
        entry(&mut header, "dkim", dkim.result.word());
        property(&mut header, "header.d", &dkim.domain);
        property(&mut header, "header.s", &dkim.selector);
    }
    entry(&mut header, "arc", results.arc.word());
    entry(&mut header, "dmarc", results.dmarc.result.word());
    if results.dmarc.result != DmarcResult::RefusedFrom {
        property(&mut header, "header.from", &results.dmarc.domain);
    }
    if let Some(policy) = results.dmarc.in_effect {
        header.push_str(" policy.dmarc=");
        header.push_str(policy.word());
    }
    header.push_str("\r\n");
    if header.len() > limits.bytes {
        return Err(HeaderRefused::Budget);
    }
    Ok(header)
}

fn entry(header: &mut String, method: &str, word: &str) {
    header.push_str(";\r\n\t");
    header.push_str(method);
    header.push('=');
    header.push_str(word);
}

/// The longest name DNS has. A longer one was never looked up, and is left out.
const LONGEST_NAME: usize = 253;

/// Writes a name the sender chose. Whatever is not printable ASCII becomes "?", and anything but a plain
/// name goes in quotes, so it cannot end the entry.
fn property(header: &mut String, property: &str, Name(value): &Name) {
    if value.is_empty() || value.len() > LONGEST_NAME {
        return;
    }
    header.push_str(if value.len() > 60 { "\r\n\t" } else { " " });
    header.push_str(property);
    header.push('=');
    if value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b".-_".contains(&byte))
    {
        header.push_str(value);
        return;
    }
    header.push('"');
    for character in value.chars() {
        match character {
            '"' | '\\' => header.extend(['\\', character]),
            ' '..='~' => header.push(character),
            _ => header.push('?'),
        }
    }
    header.push('"');
}
