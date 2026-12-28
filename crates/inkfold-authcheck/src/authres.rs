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
/// When `identifier` could not stand in a header that [`write_header`](crate::write_header) wrote.
pub fn find_own_headers(
    block: &[u8],
    identifier: &str,
    limits: TextLimits,
) -> Result<Vec<Found>, HeaderRefused> {
    if !is_identifier(identifier) {
        return Err(HeaderRefused::Identifier);
    }
    let mut bytes = limits.bytes;
    let mut found = Vec::new();
    let fields = split(block).list;
    let ours = fields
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
        let unreadable = named.is_none();
        if named.is_none_or(|named| named.eq_ignore_ascii_case(identifier.as_bytes())) {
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

    /// `[CFWS] authserv-id`, and then something that ends it.
    fn identifier(&mut self) -> Option<Vec<u8>> {
        self.skip_comments()?;
        let quoted = self.rest.first() == Some(&b'"');
        let value = if quoted {
            self.quoted()?
        } else {
            self.token()?
        };
        let ends = matches!(
            self.rest.first(),
            None | Some(b' ' | b'\t' | b'\r' | b'\n' | b';' | b'(')
        );
        (ends && !value.is_empty()).then_some(value)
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

    fn quoted(&mut self) -> Option<Vec<u8>> {
        self.next()?;
        let mut value = Vec::new();
        loop {
            match self.next()? {
                b'"' => return Some(value),
                b'\\' => value.push(self.next()?),
                // Folded: the line end is not part of the value.
                b'\r' | b'\n' => {}
                byte => value.push(byte),
            }
        }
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
