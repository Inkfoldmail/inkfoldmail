use crate::{
    Budget, Limits, Refusal,
    budget::{GROWTH, count},
};

/// The fields whose values `mail-parser` 1.1.2 decodes under the guard's settings. Of every other field it
/// copies at most the text, to repair it.
const DECODED_FIELDS: [&[u8]; 3] = [
    b"content-type",
    b"content-disposition",
    b"content-transfer-encoding",
];

/// The memory that `mail-parser` 1.1.2 may take to decode the values of [`DECODED_FIELDS`] in `message`.
/// It is found before the library runs, and it is an estimate read from the library's source.
///
/// The guard does not know yet where the header blocks are. So it looks at every line of the message, and
/// takes each that starts with the name of such a field, up to the end of the field that the library would
/// see there. The library starts a name only at the start of a line, behind blanks at most. So this covers
/// every such field, and counts some text in bodies as well.
///
/// # Errors
///
/// [`Refusal::DecodingTooLarge`] as soon as the sum passes [`Limits::decoding_bytes`].
pub(crate) fn decoding_bytes(
    message: &[u8],
    limits: &Limits,
    budget: &mut Budget,
) -> Result<u64, Refusal> {
    budget.work(message.len())?;
    let most = count(limits.decoding_bytes);
    let mut sum = 0_u64;
    let mut rest = message;
    while !rest.is_empty() {
        let blanks = rest.iter().take_while(|&&byte| is_blank(byte)).count();
        let line = rest.get(blanks..).unwrap_or_default();
        let is_decoded = DECODED_FIELDS.iter().any(|name| starts_with(line, name));
        let end = if is_decoded {
            field_end(line)
        } else {
            line_end(line)
        };
        let (taken, after) = line.split_at_checked(end).unwrap_or((line, &[]));
        if is_decoded {
            sum = sum.saturating_add(field_bytes(taken));
        }
        if sum > most {
            return Err(Refusal::DecodingTooLarge);
        }
        rest = after;
    }
    Ok(sum)
}

/// What the library skips in front of the name of a field.
fn is_blank(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\x0c')
}

fn starts_with(text: &[u8], start: &[u8]) -> bool {
    text.get(..start.len())
        .is_some_and(|first| first.eq_ignore_ascii_case(start))
}

fn line_end(text: &[u8]) -> usize {
    text.iter()
        .position(|&byte| byte == b'\n')
        .map_or(text.len(), |at| at.saturating_add(1))
}

/// A field ends at the first line end that no blank follows.
fn field_end(field: &[u8]) -> usize {
    let mut lines = field.iter().zip(field.iter().skip(1)).enumerate();
    lines
        .find(|(_, (byte, next))| **byte == b'\n' && !matches!(next, b' ' | b'\t'))
        .map_or(field.len(), |(at, _)| at.saturating_add(1))
}

/// What one field may take, [`GROWTH`] included.
///
/// - For each byte: 3 for the value as text, 9 for the value in its charset, 9 for the value joined from
///   its numbered sections, and 12 for the two work buffers. Each stage makes at most 3 bytes of one.
/// - For each `'` behind a `*`: one copy of the name of its parameter, with `-language` after it. The
///   copies are counted because `;=a'b'` uses the name of the parameter before it again, so that the
///   memory grows with a product. The library stops at 1,000 parameters. It copies a name only in an
///   extended parameter, which a `*` marks, so a `'` with no `*` before it in the field is not counted.
fn field_bytes(field: &[u8]) -> u64 {
    let len = count(field.len());
    let extended = field.iter().skip_while(|&&byte| byte != b'*');
    let marks = extended.filter(|&&byte| byte == b'\'');
    let name = len.saturating_mul(3).saturating_add(9);
    let copies = count(marks.take(1_000).count()).saturating_mul(name);
    len.saturating_mul(33)
        .saturating_add(copies)
        .saturating_mul(GROWTH)
}
