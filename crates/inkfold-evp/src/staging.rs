//! The frames by which a session of `edge-smtpd` stages a received message in `edge-spool` and reads it back
//! (SCR-107, R2; card T15l1): the header and the rules of an EVP frame, with other types and limits. The bytes of
//! a message are ciphertext, and nothing here looks into them.

use alloc::vec::Vec;

use serde::{Deserialize, Serialize};

use crate::Verdict;
use crate::frame::{Budget, FrameError, HEADER, Table, decode, encode, split};

const STAGE: u8 = 0x25;
const READ_BACK: u8 = 0x26;
const STAGED: u8 = 0xa2;
const REFUSED: u8 = 0xaf;

const TO_SPOOL: Table = Table {
    limits,
    largest: 65_540,
    half: 0,
};
const TO_SESSION: Table = Table {
    limits,
    largest: 65_540,
    half: 0x80,
};

/// The smallest and the largest `len` of a type, or `None` for any other number.
fn limits(kind: u8) -> Option<(usize, usize)> {
    match kind {
        STAGE | STAGED => Some((3, 65_540)),
        READ_BACK => Some((1, 1)),
        REFUSED => Some((2, 2)),
        _ => None,
    }
}

/// The most bytes of one staged file (SCR-107, R2, rule 4): the largest message, encrypted.
pub const LARGEST_STAGED: u64 = 52_441_616;
/// The most `ReadBack` on one connection (SCR-107, R2, rule 3).
pub const MOST_READ_BACKS: u32 = 101;
/// The one [`Budget`] that `edge-spool` has for a staging connection (SCR-107, R2, rule 9).
pub const STAGING_BUDGET: usize = 52_514_072;

// No frame has a `Debug` (INV-7).

/// The next bytes of the file: from 1 to 65,536.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stage<'a> {
    pub bytes: &'a [u8],
}

/// The next bytes of the file on their way back: from 1 to 65,536.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Staged<'a> {
    pub bytes: &'a [u8],
}

/// The `code` of a refusal of staging: one byte, with two values only (SCR-107, R2, rule 5).
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "u8", try_from = "u8")]
pub enum StagingRefusal {
    NoRoom = 1,
    Failed = 3,
}

impl From<StagingRefusal> for u8 {
    fn from(code: StagingRefusal) -> Self {
        code as Self
    }
}

impl TryFrom<u8> for StagingRefusal {
    type Error = &'static str;

    fn try_from(code: u8) -> Result<Self, Self::Error> {
        match code {
            1 => Ok(Self::NoRoom),
            3 => Ok(Self::Failed),
            _ => Err("unknown code"),
        }
    }
}

/// The frames of a session on a staging connection.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum StagingToSpool<'a> {
    Stage(Stage<'a>),
    /// Asks for the whole file from its start.
    ReadBack,
}

/// The answers of `edge-spool` on a staging connection.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SpoolToStaging<'a> {
    Staged(Staged<'a>),
    Refused(StagingRefusal),
}

impl<'a> StagingToSpool<'a> {
    /// The bytes of the largest frame, header included.
    pub const LARGEST_FRAME: usize = 4 + TO_SPOOL.largest;

    /// Reads the first frame of `input`, which is all that has arrived, and says how many bytes it took.
    /// `None` means that more bytes are needed; then `budget` is as before.
    ///
    /// # Errors
    ///
    /// Any [`FrameError`], as soon as the bytes that show it are there.
    pub fn read(input: &'a [u8], budget: &mut Budget) -> Result<Option<(Self, usize)>, FrameError> {
        let Some((kind, body)) = split(input, &TO_SPOOL, None, budget)? else {
            return Ok(None);
        };
        let frame = match kind {
            STAGE => Self::Stage(decode(body)?),
            READ_BACK => Self::ReadBack,
            // `split` has refused the others.
            _ => return Err(FrameError::WrongDirection),
        };
        Ok(Some((frame, HEADER + body.len())))
    }

    /// Appends the frame to `out`.
    ///
    /// # Errors
    ///
    /// [`FrameError::Length`] if a `Stage` is empty or above 65,536 bytes. Nothing is appended then.
    pub fn write(&self, out: &mut Vec<u8>) -> Result<(), FrameError> {
        match self {
            Self::Stage(frame) => encode(&TO_SPOOL, STAGE, frame, out),
            Self::ReadBack => encode(&TO_SPOOL, READ_BACK, &(), out),
        }
    }
}

impl<'a> SpoolToStaging<'a> {
    /// The bytes of the largest frame, header included.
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
            STAGED => Self::Staged(decode(body)?),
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
    /// [`FrameError::Length`] if a `Staged` is empty or above 65,536 bytes. Nothing is appended then.
    pub fn write(&self, out: &mut Vec<u8>) -> Result<(), FrameError> {
        match self {
            Self::Staged(frame) => encode(&TO_SESSION, STAGED, frame, out),
            Self::Refused(code) => encode(&TO_SESSION, REFUSED, code, out),
        }
    }
}

/// Whether a connection that begins with these five bytes, `len` and the type, is a staging connection. Only the
/// type says so; `len` is for the reader to judge.
#[must_use]
pub fn begins_staging(header: [u8; 5]) -> bool {
    let [.., kind] = header;
    kind == STAGE
}

/// Whether the frames of a staging connection come in the order of SCR-107, R2. It counts, and holds nothing of a
/// frame.
#[derive(Default)]
pub struct StagingOrder {
    /// The bytes of the file so far.
    bytes: u64,
    /// A `Stage` of fewer than 65,536 bytes came: it was the last.
    short: bool,
    read_backs: u32,
    over: bool,
}

impl StagingOrder {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// `frame` is the next one, whole and decoded. The answer is [`Verdict::GoOn`] or [`Verdict::Close`], and
    /// after a `Close` it is `Close` for good.
    pub fn next(&mut self, frame: &StagingToSpool<'_>) -> Verdict {
        self.over = self.over || !self.judge(frame);
        if self.over {
            Verdict::Close
        } else {
            Verdict::GoOn
        }
    }

    fn judge(&mut self, frame: &StagingToSpool<'_>) -> bool {
        match frame {
            StagingToSpool::Stage(stage) => {
                let length = stage.bytes.len();
                let bytes = self.bytes + length as u64;
                if self.read_backs > 0 || self.short || bytes > LARGEST_STAGED {
                    return false;
                }
                self.bytes = bytes;
                self.short = length < crate::LARGEST_PIECE;
                true
            }
            // No `Stage` that passes the reader is empty, so no bytes means that none came.
            StagingToSpool::ReadBack => {
                if self.bytes == 0 || self.read_backs == MOST_READ_BACKS {
                    return false;
                }
                self.read_backs += 1;
                true
            }
        }
    }
}
