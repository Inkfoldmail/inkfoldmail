use crate::{Budget, COMMAND_LINE};

/// The two halves of an address, as the lookup in the Directory takes them.
pub struct Mailbox<'a> {
    /// Without quotes and backslashes. Nothing is cut off or lowered. Empty for `""@example.com`.
    pub local: &'a [u8],
    /// Nothing is lowered. An address literal keeps its brackets.
    pub domain: &'a [u8],
}

/// Why a path is not taken. It holds no byte of the path (INV-7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MailboxError {
    /// More than [`COMMAND_LINE`] bytes, or more than the budget. Nothing was charged.
    OverBudget,
    /// A byte of `0x80` or above.
    NotAscii,
    /// Not `Local-part "@" ( Domain / address-literal )`.
    Syntax,
}

/// Reads the path of a `RCPT TO`, which has no source route any more, as a `Mailbox` of RFC 5321 section
/// 4.1.2. `room` takes a local part that was quoted.
///
/// It is laxer than the RFC about dots in the local part and hyphens in the domain, because the lookup and
/// not the parser decides which addresses exist.
///
/// # Errors
///
/// [`MailboxError`], from the first check that fails. The checks run in the order of its variants.
pub fn mailbox<'a>(
    path: &'a [u8],
    room: &'a mut [u8; COMMAND_LINE],
    budget: &mut Budget,
) -> Result<Mailbox<'a>, MailboxError> {
    if path.len() > COMMAND_LINE || !budget.charge(path.len()) {
        return Err(MailboxError::OverBudget);
    }
    if !path.is_ascii() {
        return Err(MailboxError::NotAscii);
    }
    let halves = match path {
        [b'"', rest @ ..] => quoted(rest, room),
        _ => unquoted(path),
    };
    halves
        .filter(|mailbox| is_domain(mailbox.domain))
        .ok_or(MailboxError::Syntax)
}

/// Letters, digits and the punctuation of `atext`, and dots anywhere: what `normal_form` of
/// `inkfold-signed` takes. A stricter set here would refuse mail for an address that exists.
pub(crate) fn unquoted(path: &[u8]) -> Option<Mailbox<'_>> {
    let at = path.iter().position(|byte| *byte == b'@')?;
    let (local, domain) = (path.get(..at)?, path.get(at + 1..)?);
    let good = !local.is_empty() && only(local, b"!#$%&'*+-/=?^_`{|}~.");
    good.then_some(Mailbox { local, domain })
}

/// `rest` is what stands after the first quote.
pub(crate) fn quoted<'a>(mut rest: &'a [u8], room: &'a mut [u8]) -> Option<Mailbox<'a>> {
    let mut length = 0;
    loop {
        let (byte, behind) = match rest {
            [b'"', b'@', domain @ ..] => {
                let local = room.get(..length)?;
                return Some(Mailbox { local, domain });
            }
            [b'\\', byte @ b' '..=b'~', behind @ ..]
            | [
                byte @ (b' ' | b'!' | b'#'..=b'[' | b']'..=b'~'),
                behind @ ..,
            ] => (byte, behind),
            _ => return None,
        };
        *room.get_mut(length)? = *byte;
        length += 1;
        rest = behind;
    }
}

/// A domain, or an address literal, which is recognised and not read.
fn is_domain(domain: &[u8]) -> bool {
    match domain {
        [b'[', literal @ .., b']'] => !literal.is_empty() && only(literal, b".:-"),
        _ => domain
            .split(|byte| *byte == b'.')
            .all(|label| !label.is_empty() && only(label, b"-")),
    }
}

/// Whether `bytes` has only letters, digits and `more`.
fn only(bytes: &[u8], more: &[u8]) -> bool {
    bytes
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || more.contains(byte))
}
