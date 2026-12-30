//! The frames between a session of `edge-smtpd` and `edge-keyd` (SCR-051, Parts 1 and 2), and those between
//! `edge-out` and `edge-keyd` (SCR-057) and between `edge-spool` and `edge-keyd` (SCR-084): the header and the rules of an EVP frame, with other types and limits.
//! Whether an answer belongs to the open request is the caller's to check.

use alloc::vec::Vec;

use serde::{Deserialize, Deserializer, Serialize, de::Error};

use crate::frame::{Budget, FrameError, HEADER, Table, decode, encode, split};

const SIGN_TLS: u8 = 0x11;
const SIGN_SEAL: u8 = 0x12;
const SIGN_DKIM: u8 = 0x13;
const SIGN_LINK: u8 = 0x15;
const TLS_SIGNATURE: u8 = 0x91;
const SEAL_SIGNATURE: u8 = 0x92;
const DKIM_SIGNATURES: u8 = 0x93;
const LINK_SIGNATURE: u8 = 0x95;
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

const OUT_TO_KEYD: Table = Table {
    limits: out_limits,
    largest: 65_827,
    half: 0,
};
const KEYD_TO_OUT: Table = Table {
    limits: out_limits,
    largest: 1_883,
    half: 0x80,
};

const SPOOL_TO_KEYD: Table = Table {
    limits: spool_limits,
    largest: 50,
    half: 0,
};
const KEYD_TO_SPOOL: Table = Table {
    limits: spool_limits,
    largest: 65,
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

/// The same on a connection of `edge-out` (SCR-057, decision 2). It knows the other two requests, so that they
/// are answered with [`Refusal::NotAllowed`].
fn out_limits(kind: u8) -> Option<(usize, usize)> {
    match kind {
        SIGN_TLS | SIGN_SEAL | REFUSED => limits(kind),
        SIGN_DKIM => Some((37, 65_827)),
        DKIM_SIGNATURES => Some((3, 1_883)),
        _ => None,
    }
}

/// The same on a connection of `edge-spool` (SCR-084, decision 3). The requests of the others are unknown here.
fn spool_limits(kind: u8) -> Option<(usize, usize)> {
    match kind {
        SIGN_LINK => Some((34, 50)),
        LINK_SIGNATURE => Some((65, 65)),
        REFUSED => limits(kind),
        _ => None,
    }
}

/// The largest `transcript_hash` of a [`SignTls`]. `len` alone lets 50 bytes pass beside a short `scheme`.
const LARGEST_HASH: usize = 48;

fn transcript_hash<'de, D: Deserializer<'de>>(input: D) -> Result<&'de [u8], D::Error> {
    let hash = <&[u8]>::deserialize(input)?;
    if hash.len() > LARGEST_HASH {
        return Err(D::Error::custom("too long"));
    }
    Ok(hash)
}

/// The largest `domain` and the largest `fields` of a [`SignDkim`]. `len` alone lets a longer one pass beside a
/// short other one, and an empty one too.
const LARGEST_DOMAIN: usize = 253;
const LARGEST_FIELDS: usize = 65_536;

/// From 1 to `MOST` bytes.
fn counted<'de, const MOST: usize, D: Deserializer<'de>>(input: D) -> Result<&'de [u8], D::Error> {
    let bytes = <&[u8]>::deserialize(input)?;
    if !(1..=MOST).contains(&bytes.len()) {
        return Err(D::Error::custom("empty or too long"));
    }
    Ok(bytes)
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

/// Asks for both DKIM signatures of one message. Whether `fields` obey the rules of SCR-057, decision 3, is
/// `edge-keyd`'s to check, which answers with [`Refusal::WrongValue`].
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignDkim<'a> {
    /// From 1 to 253 bytes.
    #[serde(borrow, deserialize_with = "counted::<LARGEST_DOMAIN, _>")]
    pub domain: &'a [u8],
    /// The SHA-256 of the whole body in the relaxed form.
    pub body_hash: [u8; 32],
    /// The header fields to sign, in the relaxed form, each with its CRLF. From 1 to 65,536 bytes.
    #[serde(borrow, deserialize_with = "counted::<LARGEST_FIELDS, _>")]
    pub fields: &'a [u8],
}

/// Two whole `DKIM-Signature` fields, to be put in front of the message unchanged. From 1 to 1,880 bytes.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DkimSignatures<'a> {
    pub fields: &'a [u8],
}

/// Asks for the client's signature in the TLS 1.3 handshake of the link to the vault. `len` holds the hash to 32 to
/// 48 bytes. One of 33 to 47 passes here: `edge-keyd` answers it with [`Refusal::WrongValue`].
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignLink<'a> {
    pub transcript_hash: &'a [u8],
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkSignature {
    /// The 64 bytes in two halves, as in [`SealSignature`].
    pub signature: [[u8; 32]; 2],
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

/// The requests of `edge-out`. It may only ask for [`SignDkim`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum OutToKeyd<'a> {
    SignTls(SignTls<'a>),
    SignSeal(SignSeal),
    SignDkim(SignDkim<'a>),
}

/// The answers of `edge-keyd` to `edge-out`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum KeydToOut<'a> {
    DkimSignatures(DkimSignatures<'a>),
    Refused(Refusal),
}

/// The requests of `edge-spool`. It has one.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SpoolToKeyd<'a> {
    SignLink(SignLink<'a>),
}

/// The answers of `edge-keyd` to `edge-spool`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum KeydToSpool {
    LinkSignature(LinkSignature),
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

impl<'a> OutToKeyd<'a> {
    /// The bytes of the largest request, header included: the [`Budget`] for each one.
    pub const LARGEST_FRAME: usize = 4 + OUT_TO_KEYD.largest;

    /// Reads the first frame of `input`, which is all that has arrived, and says how many bytes it took.
    /// `None` means that more bytes are needed; then `budget` is as before.
    ///
    /// # Errors
    ///
    /// Any [`FrameError`], as soon as the bytes that show it are there.
    pub fn read(input: &'a [u8], budget: &mut Budget) -> Result<Option<(Self, usize)>, FrameError> {
        let Some((kind, body)) = split(input, &OUT_TO_KEYD, None, budget)? else {
            return Ok(None);
        };
        let frame = match kind {
            SIGN_TLS => Self::SignTls(decode(body)?),
            SIGN_SEAL => Self::SignSeal(decode(body)?),
            SIGN_DKIM => Self::SignDkim(decode(body)?),
            // `split` has refused the others.
            _ => return Err(FrameError::WrongDirection),
        };
        Ok(Some((frame, HEADER + body.len())))
    }

    /// Appends the frame to `out`.
    ///
    /// # Errors
    ///
    /// [`FrameError::Length`] if `domain`, `fields` or `transcript_hash` is outside its limits. Nothing is
    /// appended then.
    pub fn write(&self, out: &mut Vec<u8>) -> Result<(), FrameError> {
        match self {
            Self::SignTls(frame) => SessionToKeyd::SignTls(*frame).write(out),
            Self::SignSeal(frame) => SessionToKeyd::SignSeal(*frame).write(out),
            Self::SignDkim(frame)
                if !(1..=LARGEST_DOMAIN).contains(&frame.domain.len())
                    || !(1..=LARGEST_FIELDS).contains(&frame.fields.len()) =>
            {
                Err(FrameError::Length)
            }
            Self::SignDkim(frame) => encode(&OUT_TO_KEYD, SIGN_DKIM, frame, out),
        }
    }
}

impl<'a> KeydToOut<'a> {
    /// The bytes of the largest answer, header included: the [`Budget`] for each one.
    pub const LARGEST_FRAME: usize = 4 + KEYD_TO_OUT.largest;

    /// Reads the first frame of `input`, which is all that has arrived, and says how many bytes it took.
    /// `None` means that more bytes are needed; then `budget` is as before.
    ///
    /// # Errors
    ///
    /// Any [`FrameError`], as soon as the bytes that show it are there.
    pub fn read(input: &'a [u8], budget: &mut Budget) -> Result<Option<(Self, usize)>, FrameError> {
        let Some((kind, body)) = split(input, &KEYD_TO_OUT, None, budget)? else {
            return Ok(None);
        };
        let frame = match kind {
            DKIM_SIGNATURES => Self::DkimSignatures(decode(body)?),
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
    /// [`FrameError::Length`] if `fields` is empty or above 1,880 bytes. Nothing is appended then.
    pub fn write(&self, out: &mut Vec<u8>) -> Result<(), FrameError> {
        match self {
            Self::DkimSignatures(frame) => encode(&KEYD_TO_OUT, DKIM_SIGNATURES, frame, out),
            Self::Refused(code) => encode(&KEYD_TO_OUT, REFUSED, code, out),
        }
    }
}

impl<'a> SpoolToKeyd<'a> {
    /// The bytes of the largest request, header included: the [`Budget`] for each one.
    pub const LARGEST_FRAME: usize = 4 + SPOOL_TO_KEYD.largest;

    /// Reads the first frame of `input`, which is all that has arrived, and says how many bytes it took.
    /// `None` means that more bytes are needed; then `budget` is as before.
    ///
    /// # Errors
    ///
    /// Any [`FrameError`], as soon as the bytes that show it are there.
    pub fn read(input: &'a [u8], budget: &mut Budget) -> Result<Option<(Self, usize)>, FrameError> {
        let Some((kind, body)) = split(input, &SPOOL_TO_KEYD, None, budget)? else {
            return Ok(None);
        };
        let frame = match kind {
            SIGN_LINK => Self::SignLink(decode(body)?),
            // `split` has refused the others.
            _ => return Err(FrameError::WrongDirection),
        };
        Ok(Some((frame, HEADER + body.len())))
    }

    /// Appends the frame to `out`.
    ///
    /// # Errors
    ///
    /// [`FrameError::Length`] if `transcript_hash` is below 32 or above 48 bytes. Nothing is appended then.
    pub fn write(&self, out: &mut Vec<u8>) -> Result<(), FrameError> {
        match self {
            Self::SignLink(frame) => encode(&SPOOL_TO_KEYD, SIGN_LINK, frame, out),
        }
    }
}

impl KeydToSpool {
    /// The bytes of the largest answer, header included: the [`Budget`] for each one.
    pub const LARGEST_FRAME: usize = 4 + KEYD_TO_SPOOL.largest;

    /// Reads the first frame of `input`, which is all that has arrived, and says how many bytes it took.
    /// `None` means that more bytes are needed; then `budget` is as before.
    ///
    /// # Errors
    ///
    /// Any [`FrameError`], as soon as the bytes that show it are there.
    pub fn read(input: &[u8], budget: &mut Budget) -> Result<Option<(Self, usize)>, FrameError> {
        let Some((kind, body)) = split(input, &KEYD_TO_SPOOL, None, budget)? else {
            return Ok(None);
        };
        let frame = match kind {
            LINK_SIGNATURE => Self::LinkSignature(decode(body)?),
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
    /// None: both frames have one size.
    pub fn write(&self, out: &mut Vec<u8>) -> Result<(), FrameError> {
        match self {
            Self::LinkSignature(frame) => encode(&KEYD_TO_SPOOL, LINK_SIGNATURE, frame, out),
            Self::Refused(code) => encode(&KEYD_TO_SPOOL, REFUSED, code, out),
        }
    }
}
