//! The frames between a session of `edge-smtpd` and `edge-keyd` (SCR-051, Parts 1 and 2): the header and the
//! rules of an EVP frame, with other types and limits. Whether an answer belongs to the open request is the
//! caller's to check.

use alloc::vec::Vec;

use serde::{Deserialize, Deserializer, Serialize, de::Error};

use crate::frame::{Budget, FrameError, HEADER, Table, decode, encode, split};

const SIGN_TLS: u8 = 0x11;
const SIGN_SEAL: u8 = 0x12;
const TLS_SIGNATURE: u8 = 0x91;
const SEAL_SIGNATURE: u8 = 0x92;
const REFUSED: u8 = 0x9f;

const TO_KEYD: Table = Table {
    limits,
    largest: 53,
    half: 0,
};
const TO_SESSION: Table = Table {
    limits,
    largest: 515,
    half: 0x80,
};

/// The smallest and the largest `len` of a type (SCR-051, section 7), or `None` for any other number, the
/// reserved ones included.
fn limits(kind: u8) -> Option<(usize, usize)> {
    match kind {
        SIGN_TLS => Some((35, 53)),
        SIGN_SEAL => Some((34, 38)),
        TLS_SIGNATURE => Some((3, 515)),
        SEAL_SIGNATURE => Some((65, 65)),
        REFUSED => Some((2, 2)),
        _ => None,
    }
}

/// The largest `transcript_hash`. `len` alone lets 50 bytes pass beside a short `scheme`.
const LARGEST_HASH: usize = 48;

fn transcript_hash<'de, D: Deserializer<'de>>(input: D) -> Result<&'de [u8], D::Error> {
    let hash = <&[u8]>::deserialize(input)?;
    if hash.len() > LARGEST_HASH {
        return Err(D::Error::custom("too long"));
    }
    Ok(hash)
}

// The order of the fields below is the order of their bytes. None has a `Debug` (INV-7).

/// Asks for the server's signature in a TLS 1.3 handshake. A hash that has neither 32 nor 48 bytes can pass
/// here: `edge-keyd` answers it with [`Refusal::WrongValue`].
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignTls<'a> {
    /// The TLS number of the signature scheme.
    pub scheme: u16,
    #[serde(borrow, deserialize_with = "transcript_hash")]
    pub transcript_hash: &'a [u8],
}

/// Asks for the edge seal of one record.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignSeal {
    pub seal_epoch: u32,
    pub digest: [u8; 32],
}

/// From 1 to 512 bytes.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsSignature<'a> {
    pub signature: &'a [u8],
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealSignature {
    /// The 64 bytes in two halves, because `serde` has no form for an array of 64.
    pub edge_sig: [[u8; 32]; 2],
}

/// The `code` of a refusal: one byte.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "u8", try_from = "u8")]
pub enum Refusal {
    NotAllowed = 1,
    OverLimit = 2,
    WrongValue = 3,
    Failed = 4,
}

impl From<Refusal> for u8 {
    fn from(code: Refusal) -> Self {
        code as Self
    }
}

impl TryFrom<u8> for Refusal {
    type Error = &'static str;

    fn try_from(code: u8) -> Result<Self, Self::Error> {
        match code {
            1 => Ok(Self::NotAllowed),
            2 => Ok(Self::OverLimit),
            3 => Ok(Self::WrongValue),
            4 => Ok(Self::Failed),
            _ => Err("unknown code"),
        }
    }
}

/// The requests of a session of `edge-smtpd`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SessionToKeyd<'a> {
    SignTls(SignTls<'a>),
    SignSeal(SignSeal),
}

/// The answers of `edge-keyd`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum KeydToSession<'a> {
    TlsSignature(TlsSignature<'a>),
    SealSignature(SealSignature),
    Refused(Refusal),
}

impl<'a> SessionToKeyd<'a> {
    /// The bytes of the largest request, header included: the [`Budget`] for each one.
    pub const LARGEST_FRAME: usize = 4 + TO_KEYD.largest;

    /// Reads the first frame of `input`, which is all that has arrived, and says how many bytes it took.
    /// `None` means that more bytes are needed; then `budget` is as before.
    ///
    /// # Errors
    ///
    /// Any [`FrameError`], as soon as the bytes that show it are there.
    pub fn read(input: &'a [u8], budget: &mut Budget) -> Result<Option<(Self, usize)>, FrameError> {
        let Some((kind, body)) = split(input, &TO_KEYD, None, budget)? else {
            return Ok(None);
        };
        let frame = match kind {
            SIGN_TLS => Self::SignTls(decode(body)?),
            SIGN_SEAL => Self::SignSeal(decode(body)?),
            // `split` has refused the others.
            _ => return Err(FrameError::WrongDirection),
        };
        Ok(Some((frame, HEADER + body.len())))
    }

    /// Appends the frame to `out`.
    ///
    /// # Errors
    ///
    /// [`FrameError::Length`] if `transcript_hash` is above 48 bytes, or too short for the smallest frame.
    /// Nothing is appended then.
    pub fn write(&self, out: &mut Vec<u8>) -> Result<(), FrameError> {
        match self {
            Self::SignTls(frame) if frame.transcript_hash.len() > LARGEST_HASH => {
                Err(FrameError::Length)
            }
            Self::SignTls(frame) => encode(&TO_KEYD, SIGN_TLS, frame, out),
            Self::SignSeal(frame) => encode(&TO_KEYD, SIGN_SEAL, frame, out),
        }
    }
}

impl<'a> KeydToSession<'a> {
    /// The bytes of the largest answer, header included: the [`Budget`] for each one.
    pub const LARGEST_FRAME: usize = 4 + TO_SESSION.largest;

    /// Reads the first frame of `input`, which is all that has arrived, and says how many bytes it took.
    /// `None` means that more bytes are needed; then `budget` is as before.
    ///
    /// # Errors
    ///
    /// Any [`FrameError`], as soon as the bytes that show it are there.
    pub fn read(input: &'a [u8], budget: &mut Budget) -> Result<Option<(Self, usize)>, FrameError> {
        let Some((kind, body)) = split(input, &TO_SESSION, None, budget)? else {
            return Ok(None);
        };
        let frame = match kind {
            TLS_SIGNATURE => Self::TlsSignature(decode(body)?),
            SEAL_SIGNATURE => Self::SealSignature(decode(body)?),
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
    /// [`FrameError::Length`] if `signature` is empty or above 512 bytes. Nothing is appended then.
    pub fn write(&self, out: &mut Vec<u8>) -> Result<(), FrameError> {
        match self {
            Self::TlsSignature(frame) => encode(&TO_SESSION, TLS_SIGNATURE, frame, out),
            Self::SealSignature(frame) => encode(&TO_SESSION, SEAL_SIGNATURE, frame, out),
            Self::Refused(code) => encode(&TO_SESSION, REFUSED, code, out),
        }
    }
}
