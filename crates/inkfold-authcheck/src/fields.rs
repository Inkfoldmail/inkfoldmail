//! Our own list of the fields in a header block. We split at CRLF only.

use std::ops::Range;

/// One field: its bytes in the block, line end included, and where its colon is.
pub(crate) struct Field {
    pub(crate) range: Range<usize>,
    colon: usize,
}

impl Field {
    /// The name as it stands in the block, with any spaces before the colon.
    pub(crate) fn raw_name<'a>(&self, block: &'a [u8]) -> &'a [u8] {
        block.get(self.range.start..self.colon).unwrap_or_default()
    }

    /// Everything after the colon, line end included.
    pub(crate) fn value<'a>(&self, block: &'a [u8]) -> &'a [u8] {
        block
            .get(self.colon + 1..self.range.end)
            .unwrap_or_default()
    }

    pub(crate) fn is(&self, block: &[u8], name: &str) -> bool {
        self.raw_name(block)
            .trim_ascii_end()
            .eq_ignore_ascii_case(name.as_bytes())
    }
}

pub(crate) struct Fields {
    pub(crate) list: Vec<Field>,
    /// Every line belongs to a field and ends in CRLF, and there is no bare CR or LF.
    pub(crate) readable: bool,
}

/// Splits a header block, with or without the empty line that ends it.
///
/// Of an unreadable block it lists the fields it can make out.
pub(crate) fn split(block: &[u8]) -> Fields {
    let mut fields = Fields {
        list: Vec::new(),
        readable: true,
    };
    let mut start = 0;
    while let Some(rest) = block.get(start..).filter(|rest| !rest.is_empty()) {
        let line = rest.windows(2).position(|pair| pair == b"\r\n");
        let end = start + line.map_or(rest.len(), |at| at + 2);
        let text = rest.get(..line.unwrap_or(rest.len())).unwrap_or_default();
        if text.is_empty() {
            // The empty line. A block that starts with it has no field and is no header block.
            fields.readable &= end == block.len() && start > 0;
            break;
        }
        fields.readable &= line.is_some() && !text.iter().any(|byte| b"\r\n".contains(byte));
        if matches!(text.first(), Some(b' ' | b'\t')) {
            match fields.list.last_mut() {
                Some(field) if field.range.end == start => field.range.end = end,
                _ => fields.readable = false,
            }
        } else {
            match name_length(text) {
                Some(length) => {
                    fields.list.push(Field {
                        range: start..end,
                        colon: start + length,
                    });
                }
                None => fields.readable = false,
            }
        }
        start = end;
    }
    fields
}

/// Where the colon is, when a field name stands before it: printable ASCII, then perhaps spaces.
fn name_length(line: &[u8]) -> Option<usize> {
    let colon = line.iter().position(|&byte| byte == b':')?;
    let name = line.get(..colon)?.trim_ascii_end();
    (!name.is_empty() && name.iter().all(u8::is_ascii_graphic)).then_some(colon)
}
