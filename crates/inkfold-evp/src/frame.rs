//! The bytes of a frame (SCR-036): `u32 len | u8 type | body`. No I/O: the caller passes in what has
//! arrived so far, and closes the connection on any error (spec B7).

use alloc::{vec, vec::Vec};

use postcard::ser_flavors::Size;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::handover::{LARGEST_ROUTING, routing};
use crate::{OutDone, OutStatus, OutStore, Submit, SubmitPiece};

pub(crate) const HELLO: u8 = 0x01;
pub(crate) const DELIVER: u8 = 0x02;
const OUT_STATUS: u8 = 0x03;
const SUBMISSION_KEY: u8 = 0x04;
const AUDIT_HEAD: u8 = 0x05;
const PING: u8 = 0x06;
pub(crate) const DELIVER_PIECE: u8 = 0x07;
pub(crate) const DELIVER_STOP: u8 = 0x08;
const OUT_STORE: u8 = 0x09;
pub(crate) const WELCOME: u8 = 0x81;
const ACK: u8 = 0x82;
const NACK: u8 = 0x83;
const DIRECTORY: u8 = 0x84;
const KEY_BUNDLE: u8 = 0x85;
const SUBMIT: u8 = 0x87;
const PONG: u8 = 0x88;
const SUBMIT_PIECE: u8 = 0x89;
const SUBMIT_STOP: u8 = 0x8a;
const OUT_DONE: u8 = 0x8b;
const DEVICE_LIST: u8 = 0x8c;
const SMALLEST_DEVICE_LIST: usize = 247;
const LARGEST_DEVICE_LIST: usize = 7_846;

/// `len` and the type byte.
pub(crate) const HEADER: usize = 4 + 1;

/// The highest bit of a type number says who sends the frame (SCR-036, decision 3).
const EDGE: u8 = 0;
const VAULT: u8 = 0x80;

/// The largest `len` of any type here (SCR-036, decision 8; SCR-054, decision 3).
const LARGEST_LEN: usize = 1_048_576;

/// The bytes of the largest frame here, header included: a [`Budget`] of this covers any one frame.
pub const LARGEST_FRAME: usize = 4 + LARGEST_LEN;

/// The most bytes of the `signed` of a [`Directory`] (SCR-088, decision 6).
pub const LARGEST_DIRECTORY: usize = 398_640;

/// The smallest and the largest `len` of a type, or `None` for a number that is not built: a
/// reserved one counts as unknown (SCR-036, decision 3).
fn limits(kind: u8) -> Option<(usize, usize)> {
    match kind {
        HELLO | WELCOME => Some((2, 4)),
        DELIVER => Some((103, 65_543)),
        DELIVER_PIECE | SUBMIT_PIECE => Some((3, 65_540)),
        PING | PONG | DELIVER_STOP | SUBMIT_STOP => Some((1, 1)),
        ACK | OUT_DONE => Some((33, 33)),
        NACK => Some((35, 41)),
        // The type byte, at most 3 for the count, and `signed`.
        DIRECTORY => Some((2, 1 + 3 + LARGEST_DIRECTORY)),
        AUDIT_HEAD => Some((34, 43)),
        OUT_STORE => Some((18, 27)),
        OUT_STATUS => Some((35, 44)),
        SUBMIT => Some((67, 79)),
        DEVICE_LIST => Some((1 + 2 + SMALLEST_DEVICE_LIST, 1 + 2 + LARGEST_DEVICE_LIST)),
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
    /// `len` is 0 or outside the limits of the type, or not that of the piece that is due. Also for a frame to
    /// write.
    Length,
    /// No frame that is built has this type number, whether it is reserved or not.
    UnknownType,
    /// The type belongs to the other direction.
    WrongDirection,
    /// The type may not come first: a side waits for `Hello`, or for `Welcome`, and for nothing else.
    WrongFirst,
    /// The type may not come now: a `Deliver` inside a record, or a piece or a stop outside one.
    Order,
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

/// Begins a record. The four parts follow, joined, in [`DeliverPiece`] frames; none follows if all are empty.
/// Nothing here checks `edge_sig`, and [`crate::Records`] judges `lens`.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Deliver<'a> {
    pub delivery_id: [u8; 16],
    pub account: Uuid,
    /// At most 65,418 bytes.
    #[serde(borrow, deserialize_with = "routing")]
    pub routing: &'a [u8],
    pub seal_epoch: u32,
    /// The lengths of `pkesk`, `envelope`, `seipd` and `previews`, in the order of the spool file. **Two that are
    /// exchanged pass every check.**
    pub lens: [u32; 4],
    /// The 64 bytes in two halves, because `serde` has no form for an array of 64.
    pub edge_sig: [[u8; 32]; 2],
}

/// The next bytes of the four parts: the smaller of 65,536 and what is left.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliverPiece<'a> {
    pub bytes: &'a [u8],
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

impl KeyBundle<'_> {
    /// Whether this bundle fits the SCR-215 paired flight. Standalone framing keeps its existing limits.
    #[must_use]
    pub fn fits_device_pair(&self) -> bool {
        (68..=16_384).contains(&self.signed.len())
    }
}

/// An opaque signed device list for the next `KeyBundle` on this link (SCR-215).
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceList<'a> {
    pub signed: &'a [u8],
}

impl DeviceList<'_> {
    fn check_length(&self) -> Result<(), FrameError> {
        if (SMALLEST_DEVICE_LIST..=LARGEST_DEVICE_LIST).contains(&self.signed.len()) {
            Ok(())
        } else {
            Err(FrameError::Length)
        }
    }
}

/// The routes of the install, relayed unchanged. Nothing here looks into `signed`, and an empty one passes.
/// **`dir_key` is in it** (SCR-088, decision 1): it goes into no log, and a buffer that holds it is wiped.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Directory<'a> {
    pub signed: &'a [u8],
}

/// The frames that the edge sends.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum EdgeToVault<'a> {
    Hello(Hello),
    Deliver(Deliver<'a>),
    SubmissionKey(SubmissionKey<'a>),
    AuditHead(AuditHead),
    Ping,
    DeliverPiece(DeliverPiece<'a>),
    /// Ends a record early. The vault keeps nothing of it.
    DeliverStop,
    /// The first frame of each connection of `edge-out`.
    OutStore(OutStore),
    OutStatus(OutStatus),
}

/// The frames that the vault sends.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum VaultToEdge<'a> {
    Welcome(Welcome),
    Ack(Ack),
    Nack(Nack),
    Directory(Directory<'a>),
    KeyBundle(KeyBundle<'a>),
    DeviceList(DeviceList<'a>),
    Pong,
    Submit(Submit),
    SubmitPiece(SubmitPiece<'a>),
    /// Ends the body of a submission early. The edge drops what it has and answers nothing.
    SubmitStop,
    OutDone(OutDone),
}

impl<'a> EdgeToVault<'a> {
    /// Reads the first frame of `input`, which is all that has arrived, and says how many bytes it took.
    /// `None` means that more bytes are needed; then `budget` is as before. It knows no order between frames:
    /// that is for [`crate::Records`].
    ///
    /// # Errors
    ///
    /// Any [`FrameError`], as soon as the bytes that show it are there.
    pub fn read(input: &'a [u8], budget: &mut Budget) -> Result<Option<(Self, usize)>, FrameError> {
        Self::read_if(input, |_, _| Ok(()), budget)
    }

    /// [`Self::read`] with one check more, as [`split_if`] has it.
    pub(crate) fn read_if(
        input: &'a [u8],
        fits: impl Fn(u8, usize) -> Result<(), FrameError>,
        budget: &mut Budget,
    ) -> Result<Option<(Self, usize)>, FrameError> {
        let Some((kind, body)) = split_if(input, &TO_VAULT, None, fits, budget)? else {
            return Ok(None);
        };
        let frame = match kind {
            HELLO => Self::Hello(decode(body)?),
            DELIVER => Self::Deliver(decode(body)?),
            SUBMISSION_KEY => Self::SubmissionKey(decode(body)?),
            AUDIT_HEAD => Self::AuditHead(decode(body)?),
            PING => Self::Ping,
            DELIVER_PIECE => Self::DeliverPiece(decode(body)?),
            DELIVER_STOP => Self::DeliverStop,
            OUT_STORE => Self::OutStore(decode(body)?),
            OUT_STATUS => Self::OutStatus(decode(body)?),
            // `split` has refused the others.
            _ => return Err(FrameError::WrongDirection),
        };
        Ok(Some((frame, HEADER + body.len())))
    }

    /// Appends the frame to `out`.
    ///
    /// # Errors
    ///
    /// [`FrameError::Length`] if `signed` is too long, `routing` is above 65,418 bytes, or a piece is empty or
    /// above 65,536 bytes. [`FrameError::Body`] for an [`crate::OutCode::Refused`] with a number outside 16 to 31,
    /// and for a `Send(0)`. Nothing is appended then.
    pub fn write(&self, out: &mut Vec<u8>) -> Result<(), FrameError> {
        match self {
            Self::Hello(frame) => encode(&TO_VAULT, HELLO, frame, out),
            Self::Deliver(frame) if frame.routing.len() > LARGEST_ROUTING => {
                Err(FrameError::Length)
            }
            Self::Deliver(frame) => encode(&TO_VAULT, DELIVER, frame, out),
            Self::SubmissionKey(frame) => encode(&TO_VAULT, SUBMISSION_KEY, frame, out),
            Self::AuditHead(frame) => encode(&TO_VAULT, AUDIT_HEAD, frame, out),
            Self::Ping => encode(&TO_VAULT, PING, &(), out),
            Self::DeliverPiece(frame) => encode(&TO_VAULT, DELIVER_PIECE, frame, out),
            Self::DeliverStop => encode(&TO_VAULT, DELIVER_STOP, &(), out),
            Self::OutStore(frame) => encode(&TO_VAULT, OUT_STORE, frame, out),
            Self::OutStatus(frame) => encode(&TO_VAULT, OUT_STATUS, frame, out),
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
            DIRECTORY => Self::Directory(decode(body)?),
            KEY_BUNDLE => Self::KeyBundle(decode(body)?),
            DEVICE_LIST => {
                let list: DeviceList<'_> = decode(body)?;
                list.check_length()?;
                Self::DeviceList(list)
            }
            PONG => Self::Pong,
            SUBMIT => Self::Submit(decode(body)?),
            SUBMIT_PIECE => Self::SubmitPiece(decode(body)?),
            SUBMIT_STOP => Self::SubmitStop,
            OUT_DONE => Self::OutDone(decode(body)?),
            // `split` has refused the others.
            _ => return Err(FrameError::WrongDirection),
        };
        Ok(Some((frame, HEADER + body.len())))
    }

    /// Appends the frame to `out`.
    ///
    /// # Errors
    ///
    /// [`FrameError::Length`] if `signed` is too long, or a piece is empty or above 65,536 bytes.
    /// [`FrameError::Body`] for a [`Submit`] whose `size` is 0 or above [`crate::LARGEST_SUBMISSION`], or whose
    /// `ask` is 0. Nothing is appended then.
    pub fn write(&self, out: &mut Vec<u8>) -> Result<(), FrameError> {
        match self {
            Self::Welcome(frame) => encode(&TO_EDGE, WELCOME, frame, out),
            Self::Ack(frame) => encode(&TO_EDGE, ACK, frame, out),
            Self::Nack(frame) => encode(&TO_EDGE, NACK, frame, out),
            Self::Directory(frame) => encode(&TO_EDGE, DIRECTORY, frame, out),
            Self::KeyBundle(frame) => encode(&TO_EDGE, KEY_BUNDLE, frame, out),
            Self::DeviceList(frame) => {
                frame.check_length()?;
                encode(&TO_EDGE, DEVICE_LIST, frame, out)
            }
            Self::Pong => encode(&TO_EDGE, PONG, &(), out),
            Self::Submit(frame) => encode(&TO_EDGE, SUBMIT, frame, out),
            Self::SubmitPiece(frame) => encode(&TO_EDGE, SUBMIT_PIECE, frame, out),
            Self::SubmitStop => encode(&TO_EDGE, SUBMIT_STOP, &(), out),
            Self::OutDone(frame) => encode(&TO_EDGE, OUT_DONE, frame, out),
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
    split_if(input, table, awaited, |_, _| Ok(()), budget)
}

/// [`split`] with one check more: `fits` judges a type and a `len` that are within the limits, before the budget
/// is charged for the body (SCR-054, decision 8).
fn split_if<'a>(
    input: &'a [u8],
    table: &Table,
    awaited: Option<u8>,
    fits: impl Fn(u8, usize) -> Result<(), FrameError>,
    budget: &mut Budget,
) -> Result<Option<(u8, &'a [u8])>, FrameError> {
    let mut left = Budget(budget.0);
    let result = split_within(input, table, awaited, fits, &mut left);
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
    fits: impl Fn(u8, usize) -> Result<(), FrameError>,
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
    fits(kind, len)?;
    budget.charge(len - 1)?;
    Ok(rest.get(..len - 1).map(|body| (kind, body)))
}

/// Encoding again finds what postcard lets pass: bytes left over, and numbers longer than needed (SCR-036,
/// decision 7). The second encoding is wiped, and never grows (SCR-064, decision 4).
pub(crate) fn decode<'a, T: Deserialize<'a> + Serialize>(body: &'a [u8]) -> Result<T, FrameError> {
    let frame = postcard::from_bytes(body).map_err(|_| FrameError::Body)?;
    let mut room = Zeroizing::new(vec![0; body.len()]);
    let again = postcard::to_slice(&frame, &mut room).map_err(|_| FrameError::Body)?;
    if again == body {
        Ok(frame)
    } else {
        Err(FrameError::Body)
    }
}

/// Refuses a frame outside the limits of its own type, or with a value that its type does not encode. Then
/// nothing is appended. The copy of the body is wiped, and never grows (SCR-064, decision 4).
pub(crate) fn encode(
    table: &Table,
    kind: u8,
    frame: &impl Serialize,
    out: &mut Vec<u8>,
) -> Result<(), FrameError> {
    let size = postcard::serialize_with_flavor(frame, Size::default());
    let size: usize = size.map_err(|_| FrameError::Body)?;
    let len = size + 1;
    let (smallest, largest) = (table.limits)(kind).ok_or(FrameError::UnknownType)?;
    if !(smallest..=largest).contains(&len) {
        return Err(FrameError::Length);
    }
    let len = u32::try_from(len).map_err(|_| FrameError::Length)?;
    let mut body = Zeroizing::new(vec![0; size]);
    postcard::to_slice(frame, &mut body).map_err(|_| FrameError::Body)?;
    out.extend(len.to_be_bytes());
    out.push(kind);
    out.extend_from_slice(&body);
    Ok(())
}
