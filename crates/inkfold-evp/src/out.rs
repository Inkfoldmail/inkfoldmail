//! The frames of outgoing mail (SCR-005, section 3). The order between them, the waiting and the repeating are for
//! their callers.

use serde::{Deserialize, Deserializer, Serialize, Serializer, de, ser};

use crate::Uuid;

/// The largest `size` of a [`Submit`].
pub const LARGEST_SUBMISSION: u32 = 75_497_472;

// The order of the fields below is the order of their bytes. None has a `Debug` (INV-7).

/// Which store the edge has.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutStore {
    pub store: [u8; 16],
    /// The highest number that the store has given out.
    pub accepted: u64,
}

/// Offers a submission. Its bytes follow in [`SubmitPiece`] frames, if the edge says [`OutCode::Send`].
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Submit {
    pub submission_id: [u8; 16],
    pub account: Uuid,
    pub key_id: [u8; 32],
    /// The bytes of the sealed message: from 1 to [`LARGEST_SUBMISSION`].
    #[serde(serialize_with = "size")]
    pub size: u32,
    /// Which `Submit` this is: greater than every one the vault wrote since it started. 1 or more. The last field.
    #[serde(serialize_with = "ask")]
    pub ask: u64,
}

/// The next bytes of the last [`Submit`]: the smaller of 65,536 and what is left.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitPiece<'a> {
    pub bytes: &'a [u8],
}

/// What the edge says about a submission.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutStatus {
    pub submission_id: [u8; 16],
    pub account: Uuid,
    pub code: OutCode,
}

/// The vault has stored the final code of this submission.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutDone {
    pub submission_id: [u8; 16],
    pub account: Uuid,
}

/// The `code` of an [`OutStatus`] with its `value`, which only four of the codes have.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum OutCode {
    /// The edge does not know the id and has room: send the pieces. The `ask` of the [`Submit`] that this answers.
    Send(u64),
    /// Not now, for a reason of the account or of the edge. The seconds to wait, as the edge says them: any number.
    Later(u64),
    /// Not now, for this message only. The seconds to wait, as in `Later`.
    NotYet(u64),
    /// On the edge's disk, with this number. The edge answers for it from now on.
    Accepted(u64),
    /// Final: a receiving server took it for every recipient.
    Delivered,
    /// Final: at least one recipient did not get it.
    Undelivered,
    /// The key is gone, and the edge never took the submission.
    KeyExpired,
    /// Final: the edge took it and can no longer say what happened.
    Lost,
    /// A check failed, and the edge never took it. The code itself, from 16 to 31: no other is written.
    Refused(u8),
}

impl Serialize for OutCode {
    fn serialize<S: Serializer>(&self, output: S) -> Result<S::Ok, S::Error> {
        let code_and_value: (u8, u64) = match *self {
            Self::Send(ask @ 1..) => (1, ask),
            Self::Send(0) => return Err(ser::Error::custom("no ask of a Send")),
            Self::Later(seconds) => (2, seconds),
            Self::NotYet(seconds) => (3, seconds),
            Self::Accepted(number) => (4, number),
            Self::Delivered => (5, 0),
            Self::Undelivered => (6, 0),
            Self::KeyExpired => (7, 0),
            Self::Lost => (8, 0),
            Self::Refused(code @ 16..=31) => (code, 0),
            Self::Refused(_) => return Err(ser::Error::custom("no code of a refusal")),
        };
        code_and_value.serialize(output)
    }
}

impl<'de> Deserialize<'de> for OutCode {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        match <(u8, u64)>::deserialize(input)? {
            (1, ask @ 1..) => Ok(Self::Send(ask)),
            (2, seconds) => Ok(Self::Later(seconds)),
            (3, seconds) => Ok(Self::NotYet(seconds)),
            (4, number) => Ok(Self::Accepted(number)),
            (5, 0) => Ok(Self::Delivered),
            (6, 0) => Ok(Self::Undelivered),
            (7, 0) => Ok(Self::KeyExpired),
            (8, 0) => Ok(Self::Lost),
            (code @ 16..=31, 0) => Ok(Self::Refused(code)),
            _ => Err(de::Error::custom("unknown code, or a value where 0 is due")),
        }
    }
}

/// Reading rests on this too: `decode` writes each body again.
#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "the signature is of serde"
)]
fn size<S: Serializer>(size: &u32, output: S) -> Result<S::Ok, S::Error> {
    if !(1..=LARGEST_SUBMISSION).contains(size) {
        return Err(ser::Error::custom("no size of a submission"));
    }
    size.serialize(output)
}

/// As `size`: 0 is refused both ways.
#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "the signature is of serde"
)]
fn ask<S: Serializer>(ask: &u64, output: S) -> Result<S::Ok, S::Error> {
    if *ask == 0 {
        return Err(ser::Error::custom("no ask of a Submit"));
    }
    ask.serialize(output)
}
