use crate::{
    Budget, Limits, Refusal,
    budget::{GROWTH, count},
};

/// The fields whose values `mail-parser` 1.1.2 decodes under the guard's settings, without the
/// `content-` they start with. Of every other field it copies at most the text, to repair it.
const DECODED_FIELDS: [&[u8]; 3] = [b"type", b"disposition", b"transfer-encoding"];

/// The memory that `mail-parser` 1.1.2 may take to decode the values of [`DECODED_FIELDS`] in `message`.
/// It is found before the library runs, and it is an estimate read from the library's source.
///
/// The guard does not know yet where the header blocks are. So it looks for the names of the fields in
/// the whole message, and takes each up to the end of the field that the library would see there: a line
/// end that no blank follows. That covers every such field, and counts some text in bodies as well.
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
    while let Some(field) = next_field(rest) {
        let end = field_end(field);
        sum = sum.saturating_add(field_bytes(field.get(..end).unwrap_or(field)));
        if sum > most {
            return Err(Refusal::DecodingTooLarge);
        }
        rest = field.get(end..).unwrap_or_default();
    }
    Ok(sum)
}

/// The rest of `text` from after the next `content-` that starts the name of a decoded field.
fn next_field(mut text: &[u8]) -> Option<&[u8]> {
    loop {
        let dash = text.iter().position(|&byte| byte == b'-')?;
        let (before, after) = text.split_at_checked(dash.saturating_add(1))?;
        let is_content = before
            .last_chunk::<8>()
            .is_some_and(|start| start.eq_ignore_ascii_case(b"content-"));
        if is_content && DECODED_FIELDS.iter().any(|name| starts_with(after, name)) {
            return Some(after);
        }
        text = after;
    }
}

fn starts_with(text: &[u8], start: &[u8]) -> bool {
    text.get(..start.len())
        .is_some_and(|first| first.eq_ignore_ascii_case(start))
}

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
/// - For each `'`: one copy of the name of its parameter, with `-language` after it. The copies are
///   counted because `;=a'b'` uses the name of the parameter before it again, so that the memory grows
///   with a product. The library stops at 1,000 parameters.
fn field_bytes(field: &[u8]) -> u64 {
    let len = count(field.len());
    let marks = field.iter().filter(|&&byte| byte == b'\'');
    let name = len.saturating_mul(3).saturating_add(9);
    let copies = count(marks.take(1_000).count()).saturating_mul(name);
    len.saturating_mul(33)
        .saturating_add(copies)
        .saturating_mul(GROWTH)
}
