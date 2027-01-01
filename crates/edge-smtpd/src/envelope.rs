//! The paths and the parameters of `MAIL` and `RCPT` (SCR-029, rows 16 to 25, and rules 4, 5, 10 and 17).

use inkfold_smtp_codec::Envelope as Argument;

use crate::order::{Hello, State};
use crate::ports::Account;
use crate::reply::{self, Reply};

/// `SIZE 52428800` (B5.1).
pub const MESSAGE_BYTES: usize = 52_428_800;

/// Who sent a message to whom. No `Debug`, so that no address reaches a log by accident (INV-7).
#[derive(Default)]
pub struct Envelope {
    /// Without a source route. Empty for `<>`.
    pub sender: Vec<u8>,
    /// What `SIZE` declared.
    pub size: Option<usize>,
    /// `BODY=8BITMIME`.
    pub eight_bit: bool,
    pub smtputf8: bool,
    pub require_tls: bool,
    /// The accepted ones, without a source route. `Postmaster` may be one, without a domain and in any case
    /// of letters.
    pub recipients: Vec<Vec<u8>>,
    /// One for each of `recipients`, in their order. `None`: `<Postmaster>` without an account now.
    pub accounts: Vec<Option<Account>>,
}

/// Reads the argument of `MAIL`, or gives the reply that refuses it.
pub fn sender(argument: &Argument<'_>, state: State) -> Result<Envelope, Reply> {
    let sender = mailbox(argument);
    if sender.is_empty() && !argument.path.is_empty() {
        return Err(reply::BAD_SENDER);
    }
    let mut envelope = Envelope {
        sender: sender.to_vec(),
        ..Envelope::default()
    };
    let mut body = false;
    for parameter in argument.parameters() {
        if state.hello != Hello::Ehlo {
            return Err(reply::UNKNOWN_PARAMETER);
        }
        match (&*parameter.key.to_ascii_uppercase(), parameter.value) {
            (b"SIZE", Some(digits)) if envelope.size.is_none() => {
                envelope.size = Some(number(digits).ok_or(reply::BAD_PARAMETER)?);
            }
            (b"BODY", Some(value)) if !body => {
                body = true;
                envelope.eight_bit = value.eq_ignore_ascii_case(b"8BITMIME");
                if !envelope.eight_bit && !value.eq_ignore_ascii_case(b"7BIT") {
                    return Err(reply::BAD_PARAMETER);
                }
            }
            (b"SMTPUTF8", None) if !envelope.smtputf8 => envelope.smtputf8 = true,
            (b"REQUIRETLS", None) if state.tls && !envelope.require_tls => {
                envelope.require_tls = true;
            }
            (b"REQUIRETLS", _) if !state.tls => return Err(reply::UNKNOWN_PARAMETER),
            (b"SIZE" | b"BODY" | b"SMTPUTF8" | b"REQUIRETLS", _) => {
                return Err(reply::BAD_PARAMETER);
            }
            _ => return Err(reply::UNKNOWN_PARAMETER),
        }
    }
    if envelope.size.is_some_and(|size| size > MESSAGE_BYTES) {
        return Err(reply::TOO_LARGE);
    }
    Ok(envelope)
}

/// Reads the argument of `RCPT`, or gives the reply that refuses it. No extension that the edge advertises
/// has a parameter for `RCPT`.
pub fn recipient<'a>(argument: &Argument<'a>) -> Result<&'a [u8], Reply> {
    let recipient = mailbox(argument);
    if recipient.is_empty() {
        return Err(reply::BAD_RECIPIENT);
    }
    if argument.parameters().next().is_some() {
        return Err(reply::UNKNOWN_PARAMETER);
    }
    Ok(recipient)
}

/// The path without its source route: empty if nothing stands behind the route.
fn mailbox<'a>(argument: &Argument<'a>) -> &'a [u8] {
    if !argument.has_source_route() {
        return argument.path;
    }
    let mut parts = argument.path.splitn(2, |byte| *byte == b':');
    parts.nth(1).unwrap_or_default()
}

/// `1*20DIGIT` (RFC 1870 section 3). One that is too large to count is the largest there is.
fn number(digits: &[u8]) -> Option<usize> {
    if digits.len() > 20 || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some(digits.iter().fold(0_usize, |number, digit| {
        number
            .saturating_mul(10)
            .saturating_add(usize::from(digit - b'0'))
    }))
}
