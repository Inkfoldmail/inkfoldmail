//! The frames by which a session of `edge-smtpd` hands a message to `edge-spool` (SCR-051, Part 3): the header
//! and the rules of an EVP frame, with other types and limits.

use alloc::vec::Vec;

use serde::{Deserialize, Deserializer, Serialize, de::Error};

use crate::frame::{Budget, FrameError, HEADER, Table, Uuid, decode, encode, split};

const RECORD: u8 = 0x21;
const PIECE: u8 = 0x22;
const EDGE_SIG: u8 = 0x23;
const COMMIT: u8 = 0x24;
const STORED: u8 = 0xa1;
const REFUSED: u8 = 0xaf;

const TO_SPOOL: Table = Table {
    limits,
    largest: 65_540,
    half: 0,
};
const TO_SESSION: Table = Table {
    limits,
    largest: 2,
    half: 0x80,
};

/// The smallest and the largest `len` of a type (SCR-051, section 10), or `None` for any other number.
fn limits(kind: u8) -> Option<(usize, usize)> {
    match kind {
        RECORD => Some((39, 65_479)),
        PIECE => Some((3, 65_540)),
        EDGE_SIG => Some((65, 65)),
        COMMIT | STORED => Some((1, 1)),
        REFUSED => Some((2, 2)),
        _ => None,
    }
}

/// The largest `routing` (SCR-056, decision 6). `len` alone lets 65,438 bytes pass beside short numbers.
const LARGEST_ROUTING: usize = 65_418;

fn routing<'de, D: Deserializer<'de>>(input: D) -> Result<&'de [u8], D::Error> {
    let routing = <&[u8]>::deserialize(input)?;
    if routing.len() > LARGEST_ROUTING {
        return Err(D::Error::custom("too long"));
    }
    Ok(routing)
}

// The order of the fields below is the order of their bytes. None has a `Debug` (INV-7).

/// Begins a record. The four lengths are those of its parts, in the order of the spool file.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record<'a> {
    pub delivery_id: [u8; 16],
    pub account: Uuid,
    #[serde(borrow, deserialize_with = "routing")]
    pub routing: &'a [u8],
    pub seal_epoch: u32,
    pub pkesk_len: u32,
    pub envelope_len: u32,
    pub seipd_len: u32,
    pub previews_len: u32,
}

/// The next bytes of the four parts, joined in the order of their lengths: from 1 to 65,536.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Piece<'a> {
    pub bytes: &'a [u8],
}

/// Ends a record.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeSig {
    /// The 64 bytes in two halves, because `serde` has no form for an array of 64.
    pub edge_sig: [[u8; 32]; 2],
}

/// The `code` of a refusal by `edge-spool`: one byte. The same numbers mean something else in
/// [`crate::Refusal`].
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "u8", try_from = "u8")]
pub enum SpoolRefusal {
    NoRoom = 1,
    NameInUse = 2,
    /// The message is stored whole or not at all, and nobody knows which.
    Failed = 3,
    BadRecord = 4,
}

impl From<SpoolRefusal> for u8 {
    fn from(code: SpoolRefusal) -> Self {
        code as Self
    }
}

impl TryFrom<u8> for SpoolRefusal {
    type Error = &'static str;

    fn try_from(code: u8) -> Result<Self, Self::Error> {
        match code {
            1 => Ok(Self::NoRoom),
            2 => Ok(Self::NameInUse),
            3 => Ok(Self::Failed),
            4 => Ok(Self::BadRecord),
            _ => Err("unknown code"),
        }
    }
}

/// The frames of a session of `edge-smtpd`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SessionToSpool<'a> {
    Record(Record<'a>),
    Piece(Piece<'a>),
    EdgeSig(EdgeSig),
    /// Ends the message.
    Commit,
}

/// The answers of `edge-spool`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SpoolToSession {
    /// The whole message is durable. Nothing else allows a `250`.
    Stored,
    Refused(SpoolRefusal),
}

impl<'a> SessionToSpool<'a> {
    /// The bytes of the largest frame, header included.
    pub const LARGEST_FRAME: usize = 4 + TO_SPOOL.largest;

    /// Reads the first frame of `input`, which is all that has arrived, and says how many bytes it took.
    /// `None` means that more bytes are needed; then `budget` is as before. The sizes that a `Record` names are
    /// for the order check to judge.
    ///
    /// # Errors
    ///
    /// Any [`FrameError`], as soon as the bytes that show it are there.
    pub fn read(input: &'a [u8], budget: &mut Budget) -> Result<Option<(Self, usize)>, FrameError> {
        let Some((kind, body)) = split(input, &TO_SPOOL, None, budget)? else {
            return Ok(None);
        };
        let frame = match kind {
            RECORD => Self::Record(decode(body)?),
            PIECE => Self::Piece(decode(body)?),
            EDGE_SIG => Self::EdgeSig(decode(body)?),
            COMMIT => Self::Commit,
            // `split` has refused the others.
            _ => return Err(FrameError::WrongDirection),
        };
        Ok(Some((frame, HEADER + body.len())))
    }

    /// Appends the frame to `out`.
    ///
    /// # Errors
    ///
    /// [`FrameError::Length`] if `routing` is above 65,418 bytes, or a piece is empty or above 65,536 bytes.
    /// Nothing is appended then.
    pub fn write(&self, out: &mut Vec<u8>) -> Result<(), FrameError> {
        match self {
            Self::Record(frame) if frame.routing.len() > LARGEST_ROUTING => Err(FrameError::Length),
            Self::Record(frame) => encode(&TO_SPOOL, RECORD, frame, out),
            Self::Piece(frame) => encode(&TO_SPOOL, PIECE, frame, out),
            Self::EdgeSig(frame) => encode(&TO_SPOOL, EDGE_SIG, frame, out),
            Self::Commit => encode(&TO_SPOOL, COMMIT, &(), out),
        }
    }
}

impl SpoolToSession {
    /// The bytes of the largest answer, header included: the [`Budget`] for the one answer.
    pub const LARGEST_FRAME: usize = 4 + TO_SESSION.largest;

    /// Reads the first frame of `input`, which is all that has arrived, and says how many bytes it took.
    /// `None` means that more bytes are needed; then `budget` is as before.
    ///
    /// # Errors
    ///
    /// Any [`FrameError`], as soon as the bytes that show it are there.
    pub fn read(input: &[u8], budget: &mut Budget) -> Result<Option<(Self, usize)>, FrameError> {
        let Some((kind, body)) = split(input, &TO_SESSION, None, budget)? else {
            return Ok(None);
        };
        let frame = match kind {
            STORED => Self::Stored,
            REFUSED => Self::Refused(decode(body)?),
            // `split` has refused the others.
            _ => return Err(FrameError::WrongDirection),
        };
        Ok(Some((frame, HEADER + body.len())))
    }

    /// Appends the frame to `out`.
    ///
    /// # Errors
    ///
    /// None in practice: every answer is within its limits.
    pub fn write(&self, out: &mut Vec<u8>) -> Result<(), FrameError> {
        match self {
            Self::Stored => encode(&TO_SESSION, STORED, &(), out),
            Self::Refused(code) => encode(&TO_SESSION, REFUSED, code, out),
        }
    }
}
