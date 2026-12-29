//! The bytes of a frame (SCR-036): `u32 len | u8 type | body`. No I/O: the caller passes in what has
//! arrived so far, and closes the connection on any error (spec B7).

use alloc::vec::Vec;

use serde::{Deserialize, Serialize};

pub(crate) const HELLO: u8 = 0x01;
const SUBMISSION_KEY: u8 = 0x04;
const AUDIT_HEAD: u8 = 0x05;
const PING: u8 = 0x06;
pub(crate) const WELCOME: u8 = 0x81;
const ACK: u8 = 0x82;
const NACK: u8 = 0x83;
const KEY_BUNDLE: u8 = 0x85;
const PONG: u8 = 0x88;

/// `len` and the type byte.
pub(crate) const HEADER: usize = 4 + 1;

/// The highest bit of a type number says who sends the frame (SCR-036, decision 3).
const EDGE: u8 = 0;
const VAULT: u8 = 0x80;

/// The largest `len` of any type here (SCR-036, decision 8).
const LARGEST_LEN: usize = 1_048_576;

/// The bytes of the largest frame here, header included: a [`Budget`] of this covers any one frame.
pub const LARGEST_FRAME: usize = 4 + LARGEST_LEN;

/// The smallest and the largest `len` of a type, or `None` for a number that is not built: a
/// reserved one counts as unknown (SCR-036, decision 3).
fn limits(kind: u8) -> Option<(usize, usize)> {
    match kind {
        HELLO | WELCOME => Some((2, 4)),
        PING | PONG => Some((1, 1)),
        ACK => Some((33, 33)),
        NACK => Some((35, 41)),
        AUDIT_HEAD => Some((34, 43)),
        SUBMISSION_KEY | KEY_BUNDLE => Some((2, LARGEST_LEN)),
        _ => None,
    }
}

/// What one reader and its writer know of their types. The frames between the edge's processes have tables of
/// their own (SCR-051).
pub(crate) struct Table {
    /// The smallest and the largest `len` of a type, or `None` for an unknown one.
    pub(crate) limits: fn(u8) -> Option<(usize, usize)>,
    /// The largest `len` of any type in this direction.
    pub(crate) largest: usize,
    /// The highest bit of the types of this direction.
    pub(crate) half: u8,
}

pub(crate) const TO_VAULT: Table = Table {
    limits,
    largest: LARGEST_LEN,
    half: EDGE,
};
pub(crate) const TO_EDGE: Table = Table {
    limits,
    largest: LARGEST_LEN,
    half: VAULT,
};

/// Why a frame is refused. Every one of these closes the connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// `len` is 0 or outside the limits of the type. Also for a frame to write.
    Length,
    /// No frame that is built has this type number, whether it is reserved or not.
    UnknownType,
    /// The type belongs to the other direction.
    WrongDirection,
    /// The type may not come first: a side waits for `Hello`, or for `Welcome`, and for nothing else.
    WrongFirst,
    /// The body is not the one form of a value of this type.
    Body,
    /// The [`Budget`] does not cover the frame.
    OverBudget,
}

/// A number of input bytes that may still be read (INV-5). A frame costs its whole length, header included.
///
/// Neither `Copy` nor `Clone`, so that a second budget never appears unnoticed.
#[derive(Debug)]
pub struct Budget(usize);

impl Budget {
    #[must_use]
    pub const fn new(bytes: usize) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.0
    }

    fn charge(&mut self, bytes: usize) -> Result<(), FrameError> {
        self.0 = self.0.checked_sub(bytes).ok_or(FrameError::OverBudget)?;
        Ok(())
    }
}

/// The 16 bytes of a UUID, in the order in which its text form shows them. The `serde` form of `uuid::Uuid`
/// has a length in front and is never used here (SCR-036, decision 6). No `Debug`, as [`crate::Key`].
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Uuid(pub [u8; 16]);

// The order of the fields below is the order of their bytes. None has a `Debug`, so that an id cannot reach a
// log by accident (INV-7).

/// The edge's first frame: the one version that it speaks. SCR-055, decision 2, keeps the `edge_id` of B5.3
/// out. This frame and [`Welcome`] are the same in every version, so neither can ever gain a field.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    pub proto: u16,
}

/// The vault's first frame. For the edge the link is up only if this is the number that it offered itself: any
/// other is a failed attempt, and names the newest version of the vault.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Welcome {
    pub proto: u16,
}

/// The weekly submission key. Nothing here looks into `signed`, and an empty one passes.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmissionKey<'a> {
    pub signed: &'a [u8],
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditHead {
    pub seq: u64,
    pub hash: [u8; 32],
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ack {
    pub delivery_id: [u8; 16],
    pub account: Uuid,
}

/// No text gives `code` a meaning yet, or `retry_after_s` a bound.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Nack {
    pub delivery_id: [u8; 16],
    pub account: Uuid,
    pub retry_after_s: u32,
    pub code: u16,
}

/// The key bundle, relayed unchanged. Nothing here looks into `signed`, and an empty one passes.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyBundle<'a> {
    pub signed: &'a [u8],
}

/// The frames that the edge sends.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum EdgeToVault<'a> {
    Hello(Hello),
    SubmissionKey(SubmissionKey<'a>),
    AuditHead(AuditHead),
    Ping,
}

/// The frames that the vault sends.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum VaultToEdge<'a> {
    Welcome(Welcome),
    Ack(Ack),
    Nack(Nack),
    KeyBundle(KeyBundle<'a>),
    Pong,
}

impl<'a> EdgeToVault<'a> {
    /// Reads the first frame of `input`, which is all that has arrived, and says how many bytes it took.
    /// `None` means that more bytes are needed; then `budget` is as before.
    ///
    /// # Errors
    ///
    /// Any [`FrameError`], as soon as the bytes that show it are there.
    pub fn read(input: &'a [u8], budget: &mut Budget) -> Result<Option<(Self, usize)>, FrameError> {
        let Some((kind, body)) = split(input, &TO_VAULT, None, budget)? else {
            return Ok(None);
        };
        let frame = match kind {
            HELLO => Self::Hello(decode(body)?),
            SUBMISSION_KEY => Self::SubmissionKey(decode(body)?),
            AUDIT_HEAD => Self::AuditHead(decode(body)?),
            PING => Self::Ping,
            // `split` has refused the others.
            _ => return Err(FrameError::WrongDirection),
        };
        Ok(Some((frame, HEADER + body.len())))
    }

    /// Appends the frame to `out`.
    ///
    /// # Errors
    ///
    /// [`FrameError::Length`] if `signed` is too long. Nothing is appended then.
    pub fn write(&self, out: &mut Vec<u8>) -> Result<(), FrameError> {
        match self {
            Self::Hello(frame) => encode(&TO_VAULT, HELLO, frame, out),
            Self::SubmissionKey(frame) => encode(&TO_VAULT, SUBMISSION_KEY, frame, out),
            Self::AuditHead(frame) => encode(&TO_VAULT, AUDIT_HEAD, frame, out),
            Self::Ping => encode(&TO_VAULT, PING, &(), out),
        }
    }
}

impl<'a> VaultToEdge<'a> {
    /// Reads the first frame of `input`, which is all that has arrived, and says how many bytes it took.
    /// `None` means that more bytes are needed; then `budget` is as before.
    ///
    /// # Errors
    ///
    /// Any [`FrameError`], as soon as the bytes that show it are there.
    pub fn read(input: &'a [u8], budget: &mut Budget) -> Result<Option<(Self, usize)>, FrameError> {
        let Some((kind, body)) = split(input, &TO_EDGE, None, budget)? else {
            return Ok(None);
        };
        let frame = match kind {
            WELCOME => Self::Welcome(decode(body)?),
            ACK => Self::Ack(decode(body)?),
            NACK => Self::Nack(decode(body)?),
            KEY_BUNDLE => Self::KeyBundle(decode(body)?),
            PONG => Self::Pong,
            // `split` has refused the others.
            _ => return Err(FrameError::WrongDirection),
        };
        Ok(Some((frame, HEADER + body.len())))
    }

    /// Appends the frame to `out`.
    ///
    /// # Errors
    ///
    /// [`FrameError::Length`] if `signed` is too long. Nothing is appended then.
    pub fn write(&self, out: &mut Vec<u8>) -> Result<(), FrameError> {
        match self {
            Self::Welcome(frame) => encode(&TO_EDGE, WELCOME, frame, out),
            Self::Ack(frame) => encode(&TO_EDGE, ACK, frame, out),
            Self::Nack(frame) => encode(&TO_EDGE, NACK, frame, out),
            Self::KeyBundle(frame) => encode(&TO_EDGE, KEY_BUNDLE, frame, out),
            Self::Pong => encode(&TO_EDGE, PONG, &(), out),
        }
    }
}

/// The type and the body of the first frame of `input`; `None` if more bytes are needed. It checks in the
/// order of SCR-036, decision 2. `awaited` is the only type that passes, if there is one (SCR-055, decision 4).
pub(crate) fn split<'a>(
    input: &'a [u8],
    table: &Table,
    awaited: Option<u8>,
    budget: &mut Budget,
) -> Result<Option<(u8, &'a [u8])>, FrameError> {
    let mut left = Budget(budget.0);
    let result = split_within(input, table, awaited, &mut left);
    // An unfinished frame is read again from its start, so it costs nothing yet.
    if !matches!(result, Ok(None)) {
        *budget = left;
    }
    result
}

fn split_within<'a>(
    input: &'a [u8],
    table: &Table,
    awaited: Option<u8>,
    budget: &mut Budget,
) -> Result<Option<(u8, &'a [u8])>, FrameError> {
    if input.is_empty() {
        return Ok(None);
    }
    budget.charge(4)?;
    let Some((len, rest)) = input.split_first_chunk() else {
        return Ok(None);
    };
    let len = usize::try_from(u32::from_be_bytes(*len)).map_err(|_| FrameError::Length)?;
    if !(1..=table.largest).contains(&len) {
        return Err(FrameError::Length);
    }
    budget.charge(1)?;
    let Some((&kind, rest)) = rest.split_first() else {
        return Ok(None);
    };
    let (smallest, largest) = (table.limits)(kind).ok_or(FrameError::UnknownType)?;
    if kind & VAULT != table.half {
        return Err(FrameError::WrongDirection);
    }
    if awaited.is_some_and(|awaited| awaited != kind) {
        return Err(FrameError::WrongFirst);
    }
    if !(smallest..=largest).contains(&len) {
        return Err(FrameError::Length);
    }
    budget.charge(len - 1)?;
    Ok(rest.get(..len - 1).map(|body| (kind, body)))
}

/// Encoding again finds what postcard lets pass: bytes left over, and numbers longer than needed (SCR-036,
/// decision 7).
pub(crate) fn decode<'a, T: Deserialize<'a> + Serialize>(body: &'a [u8]) -> Result<T, FrameError> {
    let frame = postcard::from_bytes(body).map_err(|_| FrameError::Body)?;
    let again = postcard::to_allocvec(&frame).map_err(|_| FrameError::Body)?;
    if again == body {
        Ok(frame)
    } else {
        Err(FrameError::Body)
    }
}

/// Refuses a frame outside the limits of its own type. Then nothing is appended.
pub(crate) fn encode(
    table: &Table,
    kind: u8,
    frame: &impl Serialize,
    out: &mut Vec<u8>,
) -> Result<(), FrameError> {
    // Encoding these types into memory does not fail, so callers are not told of this error.
    let body = postcard::to_allocvec(frame).map_err(|_| FrameError::Body)?;
    let len = body.len() + 1;
    let (smallest, largest) = (table.limits)(kind).ok_or(FrameError::UnknownType)?;
    if !(smallest..=largest).contains(&len) {
        return Err(FrameError::Length);
    }
    let len = u32::try_from(len).map_err(|_| FrameError::Length)?;
    out.extend(len.to_be_bytes());
    out.push(kind);
    out.extend(body);
    Ok(())
}
