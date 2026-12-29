//! Operation 4: finding `Authentication-Results` fields that carry our own identifier (RFC 8601, 5).

use crate::budget::TextLimits;
use crate::fields::split;
use crate::render::{HeaderRefused, is_identifier};
use std::ops::Range;

/// An `Authentication-Results` field that must not be trusted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    /// The bytes of the field in the header block, line end included.
    pub range: Range<usize>,
    /// Its identifier could not be read, or not within the budget. It may be ours.
    pub unreadable: bool,
}

/// Finds the `Authentication-Results` fields in this header block that name `identifier`, or whose
/// identifier cannot be read. The fields of other servers are left out.
///
/// The block is split in one pass. The budget is for reading the fields: past it, every further
/// `Authentication-Results` field is unreadable.
///
/// # Errors
///
/// When `identifier` could not stand in a header that [`write_header`](crate::write_header) wrote, and when
/// the block is not clean. Then fields may be hidden in it, and the message must not be taken as it is.
pub fn find_own_headers(
    block: &[u8],
    identifier: &str,
    limits: TextLimits,
) -> Result<Vec<Found>, HeaderRefused> {
    if !is_identifier(identifier) {
        return Err(HeaderRefused::Identifier);
    }
    let fields = split(block);
    if !fields.readable {
        return Err(HeaderRefused::Block);
    }
    // A name may be written with the final dot of DNS.
    let undotted = |name: &[u8]| name.strip_suffix(b".").unwrap_or(name).to_ascii_lowercase();
    let identifier = undotted(identifier.as_bytes());
    // No name in DNS ends in two dots, but a careless reader may trim them all.
    let trimmed = |mut name: &[u8]| {
        while let Some(shorter) = name.strip_suffix(b".") {
            name = shorter;
        }
        name.to_ascii_lowercase()
    };
    let mut bytes = limits.bytes;
    let mut found = Vec::new();
    let ours = fields
        .list
        .into_iter()
        .filter(|field| field.is(block, "Authentication-Results"));
    for (index, field) in ours.enumerate() {
        let mut reader = Reader {
            rest: field.value(block),
            bytes: &mut bytes,
            depth: limits.depth,
        };
        let named = if index < limits.items {
            reader.identifier()
        } else {
            None
        };
        // A careless reader joins the name and the version: `mx.example 1` or `mx.example. 1` for `mx.example1`.
        let unreadable = named.as_ref().is_none_or(|(name, version)| {
            let starts = [name.to_ascii_lowercase(), undotted(name), trimmed(name)];
            let ours = |start: &Vec<u8>| [&start[..], version].concat() == identifier;
            let joined = !version.is_empty() && starts.iter().any(ours);
            joined || (trimmed(name) == identifier && undotted(name) != identifier)
        });
        if unreadable || named.is_some_and(|(name, _)| undotted(&name) == identifier) {
            found.push(Found {
                range: field.range,
                unreadable,
            });
        }
    }
    Ok(found)
}

/// Reads the front of a field value. `None` is a value that breaks the grammar, or the budget.
struct Reader<'a> {
    rest: &'a [u8],
    bytes: &'a mut usize,
    depth: usize,
}

impl Reader<'_> {
    fn next(&mut self) -> Option<u8> {
        let (&byte, rest) = self.rest.split_first()?;
        *self.bytes = self.bytes.checked_sub(1)?;
        self.rest = rest;
        Some(byte)
    }

    /// `[CFWS] authserv-id [CFWS]`, and then the end, a version or the ";" before the results. Gives the
    /// identifier and the digits of the version.
    fn identifier(&mut self) -> Option<(Vec<u8>, Vec<u8>)> {
        self.skip_comments()?;
        let quoted = self.rest.first() == Some(&b'"');
        let value = if quoted {
            self.quoted()?
        } else {
            self.token()?
        };
        let mut version = Vec::new();
        let after = self.rest;
        self.skip_comments()?;
        if self.rest.first().is_some_and(u8::is_ascii_digit) {
            // Only space may stand before a version. A reader that drops comments and quotes would take
            // `mx.example(c)1` for `mx.example1`.
            let gap = after.strip_suffix(self.rest)?;
            if gap.is_empty() || gap.contains(&b'(') {
                return None;
            }
            while self.rest.first().is_some_and(u8::is_ascii_digit) {
                version.push(self.next()?);
            }
            self.skip_comments()?;
        }
        let ends = matches!(self.rest.first(), None | Some(b';'));
        // A name that is not ASCII may be the U-label form of ours.
        (ends && !value.is_empty() && value.is_ascii()).then_some((value, version))
    }

    /// Skips spaces, folds and nested comments.
    fn skip_comments(&mut self) -> Option<()> {
        let mut depth = 0;
        while let Some(&byte) = self.rest.first() {
            match byte {
                b'(' if depth == self.depth => return None,
                b'(' => depth += 1,
                b')' if depth > 0 => depth -= 1,
                b'\\' if depth > 0 => {
                    self.next()?;
                }
                b' ' | b'\t' | b'\r' | b'\n' => {}
                _ if depth > 0 => {}
                _ => break,
            }
            self.next()?;
        }
        (depth == 0).then_some(())
    }

    /// A quoted string that holds a plain token. In any other, a careless reader could find our name.
    fn quoted(&mut self) -> Option<Vec<u8>> {
        self.next()?;
        let value = self.token()?;
        (self.next()? == b'"').then_some(value)
    }

    /// A MIME token.
    fn token(&mut self) -> Option<Vec<u8>> {
        let mut value = Vec::new();
        while let Some(&byte) = self.rest.first() {
            if byte <= b' ' || byte == 0x7f || b"()<>@,;:\\\"/[]?=".contains(&byte) {
                break;
            }
            value.push(self.next()?);
        }
        Some(value)
    }
}
