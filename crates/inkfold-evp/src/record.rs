//! Whether the frames of a record come in the order of SCR-054, each with the right length. No I/O and no clock.

use crate::frame::{DELIVER, DELIVER_PIECE, DELIVER_STOP};
use crate::handover::{LARGEST_PIECE, LARGEST_PKESK_AND_ENVELOPE, LARGEST_RECORD};
use crate::{Budget, EdgeToVault, FrameError};

/// Reads the edge's frames one after another and counts the bytes of the open record. It holds nothing of a frame.
///
/// After an error it must not be used again: where the next frame starts is unknown. Close the connection.
#[derive(Default)]
pub struct Records {
    /// The bytes of the open record that are still to come; 0 between two records.
    left: u64,
}

/// A frame, and what it means for its record. No `Debug`, as the frames.
#[derive(Clone, Copy, PartialEq, Eq)]
#[must_use]
pub struct Counted<'a> {
    pub frame: EdgeToVault<'a>,
    /// How many bytes of the input the frame took.
    pub taken: usize,
    /// Only with a `Deliver`: the vault never takes this record and answers `Nack`. Its pieces still come, and are
    /// counted like any others.
    pub over_limits: bool,
    /// This frame brought the last byte of its record. A `DeliverStop` never does. Also true with the last piece of a
    /// record over the limits, where `over_limits` is false: the caller must remember the mark of the `Deliver`, and
    /// no `Ack` rests on this alone.
    pub whole: bool,
}

impl Records {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Reads the next frame, as [`EdgeToVault::read`]. `input` is all that has arrived since the last one ended.
    /// Five bytes show a frame that may not come now, or a piece of the wrong length: ask before a sixth is held.
    ///
    /// # Errors
    ///
    /// Any [`FrameError`], as soon as the bytes that show it are there.
    pub fn read<'a>(
        &mut self,
        input: &'a [u8],
        budget: &mut Budget,
    ) -> Result<Option<Counted<'a>>, FrameError> {
        let fits = |kind, len| fits(self.left, kind, len);
        let Some((frame, taken)) = EdgeToVault::read_if(input, fits, budget)? else {
            return Ok(None);
        };
        let (mut over_limits, mut whole) = (false, false);
        match &frame {
            EdgeToVault::Deliver(record) => {
                // Four `u32` cannot overflow a `u64`.
                let [pkesk, envelope, seipd, previews] = record.lens.map(u64::from);
                let head = pkesk + envelope;
                self.left = head + seipd + previews;
                over_limits = head > LARGEST_PKESK_AND_ENVELOPE || self.left > LARGEST_RECORD;
                whole = self.left == 0;
            }
            EdgeToVault::DeliverPiece(piece) => {
                // `fits` has bounded the piece by what is left.
                self.left = self.left.saturating_sub(piece.bytes.len() as u64);
                whole = self.left == 0;
            }
            EdgeToVault::DeliverStop => self.left = 0,
            _ => {}
        }
        Ok(Some(Counted {
            frame,
            taken,
            over_limits,
            whole,
        }))
    }
}

/// Rows 2 and 3 of SCR-054, decision 8. `left` is what the open record still needs.
fn fits(left: u64, kind: u8, len: usize) -> Result<(), FrameError> {
    let in_order = match kind {
        DELIVER => left == 0,
        DELIVER_PIECE | DELIVER_STOP => left > 0,
        _ => true,
    };
    if !in_order {
        return Err(FrameError::Order);
    }
    if kind == DELIVER_PIECE && len != piece_len(left) {
        return Err(FrameError::Length);
    }
    Ok(())
}

/// The `len` of the next piece: the type byte, the number in front of the bytes, and the bytes.
fn piece_len(left: u64) -> usize {
    let bytes = usize::try_from(left).map_or(LARGEST_PIECE, |left| left.min(LARGEST_PIECE));
    let number = match bytes {
        0..=127 => 1,
        128..=16_383 => 2,
        _ => 3,
    };
    1 + number + bytes
}
