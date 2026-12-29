//! Puts the edge's frames together from a stream that is cut anywhere, and holds one unfinished frame at most: the
//! twin of [`crate::Incoming`], with the order of a record's frames. No I/O and no clock: the caller passes in what it
//! has read, and the time.

use core::time::Duration;

use crate::frame::DELIVER;
use crate::incoming::Unfinished;
use crate::{Budget, Counted, EdgeToVault, FrameError, Records};

/// The edge's frames, put together and counted by [`Records`]. No `Debug`, as the frames.
///
/// After an error it must not be used again: where the next frame starts is unknown. Close the connection.
#[derive(Default)]
pub struct Arriving {
    unfinished: Unfinished,
    records: Records,
    /// The end of the last `Deliver` or piece of the open record; `None` between two records.
    record_since: Option<Duration>,
}

impl Arriving {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes from the front of `input` what the frame still needs, and gives the frame once it is whole.
    /// `None` means that `input` is used up and more is needed. The memory of a frame that was given is freed
    /// by the next call, also by one without input. `budget` pays as in [`Records::read`]. `now` never runs back.
    ///
    /// `may_begin`: whether a new `Deliver` may come now (row 2 of SCR-054, decision 8). It is asked when the header
    /// is there, and no more once a byte behind it was taken.
    ///
    /// # Errors
    ///
    /// Any [`FrameError`] of [`Records::read`], and [`FrameError::Order`] for a `Deliver` that may not begin. No byte
    /// behind the header is taken if the header shows it.
    pub fn next(
        &mut self,
        input: &mut &[u8],
        now: Duration,
        may_begin: bool,
        budget: &mut Budget,
    ) -> Result<Option<Counted<'_>>, FrameError> {
        let records = &mut self.records;
        self.unfinished.take(input, now, |held| {
            // It cannot be whole yet, so this costs and counts nothing. It refuses a bad header.
            records.read(held, budget)?;
            if !may_begin && matches!(held, [_, _, _, _, DELIVER]) {
                return Err(FrameError::Order);
            }
            Ok(())
        })?;
        let counted = records.read(&self.unfinished.held, budget)?;
        if let Some(counted) = &counted {
            self.unfinished.began = None;
            match counted.frame {
                EdgeToVault::Deliver(_) | EdgeToVault::DeliverPiece(_) => {
                    self.record_since = (!counted.whole).then_some(now);
                }
                EdgeToVault::DeliverStop => self.record_since = None,
                _ => {}
            }
        }
        Ok(counted)
    }

    /// Since when the peer owes bytes: the first byte of an unfinished frame, or the end of the last
    /// frame of an unfinished record, whichever came first. `None` if it owes nothing. Other frames between those of
    /// a record do not restart it (SCR-054, decision 6).
    #[must_use]
    pub fn owed_since(&self) -> Option<Duration> {
        // A frame inside a record begins after the record's last one ended.
        self.record_since.or(self.unfinished.began)
    }
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};

    use super::*;
    use crate::{Deliver, DeliverPiece, LARGEST_FRAME, SubmissionKey, Uuid};

    /// Whether a frame came.
    fn next(arriving: &mut Arriving, mut input: &[u8]) -> bool {
        let mut budget = Budget::new(LARGEST_FRAME);
        let counted = arriving.next(&mut input, Duration::ZERO, true, &mut budget);
        let came = counted.unwrap().is_some();
        assert!(input.is_empty());
        came
    }

    /// Only here can a test see the memory itself.
    #[test]
    fn inv_5_memory_follows_the_bytes_that_came() {
        let mut arriving = Arriving::new();
        // The largest `SubmissionKey`: `len` is 0x0010_0000.
        assert!(!next(&mut arriving, &[0, 0x10, 0, 0, 0x04]));
        assert!(arriving.unfinished.held.capacity() <= 64);
    }

    #[test]
    fn inv_5_the_largest_frame_between_two_pieces_has_the_room_of_one_frame() {
        let signed = vec![7; 1_048_572];
        let piece = |bytes| EdgeToVault::DeliverPiece(DeliverPiece { bytes });
        let frames = [
            EdgeToVault::Deliver(Deliver {
                delivery_id: [1; 16],
                account: Uuid([2; 16]),
                routing: &[],
                seal_epoch: 0,
                lens: [0, 0, 65_537, 0],
                edge_sig: [[3; 32]; 2],
            }),
            piece(&signed[..65_536]),
            EdgeToVault::SubmissionKey(SubmissionKey { signed: &signed }),
            piece(&signed[..1]),
        ];
        for size in [1, 7, 4_096, LARGEST_FRAME] {
            let mut arriving = Arriving::new();
            let mut most = 0;
            for frame in &frames {
                let mut bytes = Vec::new();
                assert_eq!(frame.write(&mut bytes), Ok(()));
                let mut came = 0;
                for read in bytes.chunks(size) {
                    came += usize::from(next(&mut arriving, read));
                    most = most.max(arriving.unfinished.held.capacity());
                }
                assert_eq!(came, 1);
                assert!(!next(&mut arriving, &[]));
                assert_eq!(arriving.unfinished.held.capacity(), 0);
            }
            assert_eq!(most, 1_048_580, "reads of {size}");
        }
    }
}
