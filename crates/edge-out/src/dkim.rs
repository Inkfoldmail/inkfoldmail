//! The client half of DKIM (card T24a, SCR-057): the question to `edge-keyd` for one message, and its answer in front
//! of that message. An unsigned message is never a result.
//!
//! Nothing here has a `Debug` that shows a header field or the domain (INV-7).

use inkfold_evp::{Budget, DkimSignatures, KeydToOut, Refusal, SignDkim};
use sha2::{Digest, Sha256};

/// The header fields that are signed, in the order of the question (SCR-057, decision 3).
const NAMES: [&str; 12] = [
    "from",
    "to",
    "cc",
    "subject",
    "date",
    "message-id",
    "reply-to",
    "in-reply-to",
    "references",
    "mime-version",
    "content-type",
    "content-transfer-encoding",
];

/// The most bytes of these fields, in the relaxed form (SCR-057, decision 2).
const MOST_FIELDS: usize = 65_536;

/// Why a message cannot be signed. Trying again does not help.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unfit {
    /// A CR or an LF that is not part of a CRLF, or a header field without its CRLF.
    LineEnd,
    /// A header field without a name, or a signed one with a NUL.
    Field,
    /// One of the signed fields is there twice.
    Repeated,
    /// No `From`, or not one address in one of the two forms that [`domain_of`] reads.
    From,
    /// Too many bytes of signed fields.
    TooLong,
    /// The [`Budget`] does not cover the header.
    OverBudget,
}

/// Why there is no signed message. No `Debug`, as [`Refusal`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum NotSigned {
    Refused(Refusal),
    /// The answer is not two whole `DKIM-Signature` fields.
    BadAnswer,
}

/// One message and what has to be asked before it may leave.
pub struct Question<'m> {
    message: &'m [u8],
    domain: Vec<u8>,
    body_hash: [u8; 32],
    fields: Vec<u8>,
}

impl<'m> Question<'m> {
    /// Reads the message once. Its line ends and its transfer encoding are final, and no dot is doubled yet
    /// (RFC 6376, 5.3 and 3.7). `budget` pays for the header; the body takes no memory.
    pub fn read(message: &'m [u8], budget: &mut Budget) -> Result<Self, Unfit> {
        let (header, rest) = Header::read(message, budget)?;
        let mut body = BodyHash::default();
        body.write(rest)?;
        let SigningRequest {
            domain,
            body_hash,
            fields,
        } = header.finish(body)?;
        Ok(Self {
            message,
            domain,
            body_hash,
            fields,
        })
    }

    /// To be asked again at each attempt: a signature ends after five days.
    pub fn request(&self) -> SignDkim<'_> {
        SignDkim {
            domain: &self.domain,
            body_hash: self.body_hash,
            fields: &self.fields,
        }
    }

    /// The signed message in two parts, to be sent one after the other: the answer, and the message as it was read.
    pub fn signed<'a>(&self, answer: &KeydToOut<'a>) -> Result<[&'a [u8]; 2], NotSigned>
    where
        'm: 'a,
    {
        match *answer {
            KeydToOut::Refused(code) => Err(NotSigned::Refused(code)),
            KeydToOut::DkimSignatures(DkimSignatures { fields }) if are_two_signatures(fields) => {
                Ok([fields, self.message])
            }
            KeydToOut::DkimSignatures(_) => Err(NotSigned::BadAnswer),
        }
    }
}

struct SigningRequest {
    domain: Vec<u8>,
    body_hash: [u8; 32],
    fields: Vec<u8>,
}

struct Header {
    values: [Option<Vec<u8>>; 12],
    separated: bool,
}

impl Header {
    /// Read the complete header and return any body bytes in the input. Without a separator, the body is empty.
    fn read<'a>(mut rest: &'a [u8], budget: &mut Budget) -> Result<(Self, &'a [u8]), Unfit> {
        let mut values: [Option<Vec<u8>>; 12] = Default::default();
        while !rest.is_empty() {
            let (field, after) = rest.split_at(field_length(rest, budget)?);
            rest = after;
            if field == b"\r\n" {
                return Ok((
                    Self {
                        values,
                        separated: true,
                    },
                    rest,
                ));
            }
            let (name, value) = name_and_value(field).ok_or(Unfit::Field)?;
            let is_it = |known: &&str| known.as_bytes().eq_ignore_ascii_case(name);
            let Some(at) = NAMES.iter().position(is_it) else {
                continue;
            };
            if value.contains(&0) {
                return Err(Unfit::Field);
            }
            if values[at].replace(relaxed(value)).is_some() {
                return Err(Unfit::Repeated);
            }
        }
        Ok((
            Self {
                values,
                separated: false,
            },
            rest,
        ))
    }

    /// Call after feeding the whole body. A bad From or oversize header precedes a trailing bare CR in the body.
    fn finish(self, body: BodyHash) -> Result<SigningRequest, Unfit> {
        let Self { values, .. } = self;
        let from = values[0].as_deref().ok_or(Unfit::From)?;
        let domain = domain_of(from).ok_or(Unfit::From)?;
        let mut fields = Vec::new();
        for (name, value) in NAMES.iter().zip(&values) {
            if let Some(value) = value {
                fields.extend_from_slice(name.as_bytes());
                fields.push(b':');
                fields.extend_from_slice(value);
                fields.extend_from_slice(b"\r\n");
            }
        }
        if fields.len() > MOST_FIELDS {
            return Err(Unfit::TooLong);
        }
        Ok(SigningRequest {
            domain,
            body_hash: body.finish()?,
            fields,
        })
    }
}

/// Whether an answer is the two fields of SCR-057, decision 4, in their order, and nothing else. An empty line would end
/// the header, and a third field would be one that nobody asked for.
fn are_two_signatures(answer: &[u8]) -> bool {
    signature_fields(answer).is_some()
}

fn signature_fields(answer: &[u8]) -> Option<[&[u8]; 2]> {
    let second = answer
        .strip_prefix(b"DKIM-Signature: v=1;\r\n a=ed25519-sha256;\r\n")
        .and_then(after_folded)?;
    let end = second
        .strip_prefix(b"DKIM-Signature: v=1;\r\n a=rsa-sha256;\r\n")
        .and_then(after_folded)?;
    end.is_empty()
        .then_some([&answer[..answer.len() - second.len()], second])
}

/// What follows the folded lines at the start. `None` if one of them is blank or does not end in CRLF.
fn after_folded(mut input: &[u8]) -> Option<&[u8]> {
    while input.starts_with(b" ") {
        let (line, rest) = input.split_at(input.iter().position(|byte| *byte == b'\n')? + 1);
        let text = line.strip_suffix(b"\r\n")?;
        if text.contains(&b'\r') || text.trim_ascii().is_empty() {
            return None;
        }
        input = rest;
    }
    Some(input)
}

/// The length of the first header field with its folded lines, or of the empty line that ends the header.
fn field_length(input: &[u8], budget: &mut Budget) -> Result<usize, Unfit> {
    let mut length = 0;
    loop {
        let rest = &input[length..];
        let end = rest.iter().position(|byte| *byte == b'\n');
        let line = &rest[..=end.ok_or(Unfit::LineEnd)?];
        let text = line.strip_suffix(b"\r\n").ok_or(Unfit::LineEnd)?;
        if text.contains(&b'\r') {
            return Err(Unfit::LineEnd);
        }
        let left = budget.remaining().checked_sub(line.len());
        *budget = Budget::new(left.ok_or(Unfit::OverBudget)?);
        length += line.len();
        let folded = matches!(input.get(length), Some(b' ' | b'\t'));
        if !folded || text.is_empty() {
            return Ok(length);
        }
    }
}

/// Spaces and tabs between the name and the colon are not part of the name (RFC 6376, 3.4.2). A line break there leaves a
/// name that is not readable.
fn name_and_value(field: &[u8]) -> Option<(&[u8], &[u8])> {
    let colon = field.iter().position(|byte| *byte == b':')?;
    let last = field[..colon]
        .iter()
        .rposition(|byte| !b" \t".contains(byte))?;
    let name = &field[..=last];
    let readable = name.iter().all(u8::is_ascii_graphic);
    readable.then_some((name, &field[colon + 1..]))
}

fn is_space(byte: u8) -> bool {
    b" \t\r\n".contains(&byte)
}

/// The value of a field in the relaxed form, without its CRLF (RFC 6376, 3.4.2). Each CRLF in it is known to stand
/// before white space or at the end.
fn relaxed(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let words = value.split(|byte| is_space(*byte));
    for word in words.filter(|word| !word.is_empty()) {
        if !out.is_empty() {
            out.push(b' ');
        }
        out.extend_from_slice(word);
    }
    out
}

/// The SHA-256 of a body in the relaxed form (RFC 6376, 3.4.4), which comes in pieces cut anywhere.
#[derive(Default)]
struct BodyHash {
    hash: Sha256,
    /// Something was hashed.
    text: bool,
    /// Line ends that count only if text follows.
    line_ends: usize,
    /// White space that counts only if text follows on its line.
    space: bool,
    /// The last byte was a CR.
    cr: bool,
}

impl BodyHash {
    fn write(&mut self, mut piece: &[u8]) -> Result<(), Unfit> {
        while let Some(&first) = piece.first() {
            if self.cr != (first == b'\n') {
                return Err(Unfit::LineEnd);
            }
            let mut taken = 1;
            match first {
                b'\r' => self.cr = true,
                b'\n' => {
                    self.cr = false;
                    self.space = false;
                    self.line_ends += 1;
                }
                b' ' | b'\t' => self.space = true,
                _ => {
                    let end = piece.iter().position(|byte| is_space(*byte));
                    taken = end.unwrap_or(piece.len());
                    for _ in 0..std::mem::take(&mut self.line_ends) {
                        self.hash.update(b"\r\n");
                    }
                    if std::mem::take(&mut self.space) {
                        self.hash.update(b" ");
                    }
                    self.hash.update(&piece[..taken]);
                    self.text = true;
                }
            }
            piece = &piece[taken..];
        }
        Ok(())
    }

    fn finish(mut self) -> Result<[u8; 32], Unfit> {
        if self.cr {
            return Err(Unfit::LineEnd);
        }
        if self.text {
            self.hash.update(b"\r\n");
        }
        Ok(self.hash.finalize().into())
    }
}

/// The domain of the one address in a relaxed `From`, in lower case. Reads `local@domain` and `<local@domain>`, the
/// latter with or without text in front, and nothing else: a wrong domain is worse than a refusal.
fn domain_of(from: &[u8]) -> Option<Vec<u8>> {
    let rest = after_text(from)?;
    let address = match rest.first()? {
        b'@' => from,
        b'<' => rest[1..].strip_suffix(b">")?,
        _ => return None,
    };
    let domain = after_local_part(address)?.strip_prefix(b"@")?;
    let is_name = domain.len() <= 253 && domain.split(|byte| *byte == b'.').all(is_label);
    is_name.then(|| domain.to_ascii_lowercase())
}

/// What follows the words, dots and quoted strings at the start.
fn after_text(mut input: &[u8]) -> Option<&[u8]> {
    while let Some((&first, rest)) = input.split_first() {
        input = match first {
            b'"' => after_quoted(rest)?,
            b' ' | b'.' => rest,
            _ if is_atom(first) => rest,
            _ => break,
        };
    }
    Some(input)
}

/// What follows a quoted string or a dot-atom (RFC 5322, 3.4.1).
fn after_local_part(address: &[u8]) -> Option<&[u8]> {
    if let Some(quoted) = address.strip_prefix(b"\"") {
        return after_quoted(quoted);
    }
    let (local, rest) = address.split_at(address.iter().position(|byte| *byte == b'@')?);
    let is_word = |word: &[u8]| !word.is_empty() && word.iter().all(|byte| is_atom(*byte));
    local
        .split(|byte| *byte == b'.')
        .all(is_word)
        .then_some(rest)
}

/// What follows the closing quote. `input` begins behind the opening one.
fn after_quoted(mut input: &[u8]) -> Option<&[u8]> {
    loop {
        let (&first, rest) = input.split_first()?;
        input = match first {
            b'"' => return Some(rest),
            b'\\' => {
                rest.split_first()
                    .filter(|(byte, _)| !byte.is_ascii_control())?
                    .1
            }
            _ if first.is_ascii_control() => return None,
            _ => rest,
        };
    }
}

/// A byte of an atom (RFC 5322, 3.2.3), or one of a character outside ASCII.
fn is_atom(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || !byte.is_ascii() || b"!#$%&'*+-/=?^_`{|}~".contains(&byte)
}

/// One label of a domain that `edge-keyd` can have, in either case.
fn is_label(label: &[u8]) -> bool {
    let allowed = |byte: &u8| byte.is_ascii_alphanumeric() || *byte == b'-';
    (1..=63).contains(&label.len())
        && label.iter().all(allowed)
        && !label.starts_with(b"-")
        && !label.ends_with(b"-")
}

#[cfg(test)]
mod pieces_tests;
#[cfg(test)]
mod tests;

pub(crate) mod message_checks;
