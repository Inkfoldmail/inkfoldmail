//! Puts the vault's frames together from a stream that is cut anywhere, and holds one unfinished frame at most.
//! No I/O and no clock: the caller passes in what it has read, and the time.

use alloc::vec::Vec;
use core::time::Duration;

use zeroize::Zeroizing;

use crate::{Budget, FrameError, VaultToEdge};

/// `len` and the type byte: all that [`VaultToEdge::read`] needs to refuse a frame before its body.
const HEADER: usize = 5;

/// The bytes of one unfinished frame, and nothing of the next. Both readers of the link fill it. No `Debug`, as the
/// frames.
#[derive(Default)]
pub(crate) struct Unfinished {
    /// Wiped when it is freed: a `Directory` holds `dir_key` (SCR-088, decision 5).
    pub(crate) held: Zeroizing<Vec<u8>>,
    /// When the first byte of `held` was taken; `None` once the frame was given.
    pub(crate) began: Option<Duration>,
}

impl Unfinished {
    /// Takes from the front of `input` what the frame still needs. The frame before it is freed first. `refuse` sees
    /// what is held once the header is there, and before more is taken; not if the header is the whole frame.
    pub(crate) fn take(
        &mut self,
        input: &mut &[u8],
        now: Duration,
        refuse: impl FnOnce(&[u8]) -> Result<(), FrameError>,
    ) -> Result<(), FrameError> {
        if self.began.is_none() {
            self.held = Zeroizing::default();
        }
        self.fill(HEADER, input, now);
        if let Some((&[a, b, c, d], [_kind, ..])) = self.held.split_first_chunk() {
            let len = usize::try_from(u32::from_be_bytes([a, b, c, d]));
            let whole = len.map_err(|_| FrameError::Length)?.saturating_add(4);
            if whole > HEADER {
                refuse(&self.held)?;
                self.fill(whole, input, now);
            }
        }
        Ok(())
    }

    /// Moves bytes from the front of `input` until `size` are held or `input` is used up. The room at most doubles,
    /// and never passes `size`.
    fn fill(&mut self, size: usize, input: &mut &[u8], now: Duration) {
        let missing = size.saturating_sub(self.held.len());
        let (taken, rest) = input.split_at(missing.min(input.len()));
        if !taken.is_empty() {
            let needed = self.held.len() + taken.len();
            let room = self.held.capacity();
            if needed > room {
                let room = needed.max(size.min(room.saturating_mul(2)));
                // A `Vec` that grows frees its old room unwiped, so the old one is dropped here, wiped.
                let mut grown = Zeroizing::new(Vec::with_capacity(room));
                grown.extend_from_slice(&self.held);
                self.held = grown;
            }
            self.held.extend_from_slice(taken);
            self.began.get_or_insert(now);
        }
        *input = rest;
    }
}

/// The bytes of one unfinished frame, and nothing of the next. No `Debug`, as the frames.
///
/// After an error it must not be used again: where the next frame starts is unknown. Close the connection.
#[derive(Default)]
pub struct Incoming {
    unfinished: Unfinished,
}

impl Incoming {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes from the front of `input` what the frame still needs, and gives the frame once it is whole.
    /// `None` means that `input` is used up and more is needed. The memory of a frame that was given is freed
    /// by the next call, also by one without input. `budget` pays as in [`VaultToEdge::read`].
    ///
    /// # Errors
    ///
    /// Any [`FrameError`] of [`VaultToEdge::read`]. No byte behind the header is taken if the header shows it.
    pub fn next(
        &mut self,
        input: &mut &[u8],
        now: Duration,
        budget: &mut Budget,
    ) -> Result<Option<VaultToEdge<'_>>, FrameError> {
        self.unfinished.take(input, now, |held| {
            // It cannot be whole yet, so this costs nothing. It refuses a bad header.
            VaultToEdge::read(held, budget)?;
            Ok(())
        })?;
        let frame = VaultToEdge::read(&self.unfinished.held, budget)?.map(|(frame, _)| frame);
        if frame.is_some() {
            self.unfinished.began = None;
        }
        Ok(frame)
    }

    /// When the first byte of the unfinished frame was taken. `None` between two frames.
    #[must_use]
    pub fn began(&self) -> Option<Duration> {
        self.unfinished.began
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;
    use crate::LARGEST_FRAME;

    fn next(incoming: &mut Incoming, mut input: &[u8]) -> bool {
        let mut budget = Budget::new(LARGEST_FRAME);
        let frame = incoming.next(&mut input, Duration::ZERO, &mut budget);
        frame.unwrap().is_some()
    }

    /// Only here can a test see the memory itself.
    #[test]
    fn inv_5_memory_follows_the_bytes_that_came_and_is_given_back() {
        let mut incoming = Incoming::new();
        // The largest `KeyBundle`: `len` is 0x0010_0000.
        assert!(!next(&mut incoming, &[0, 0x10, 0, 0, 0x85]));
        assert!(incoming.unfinished.held.capacity() <= 64);

        // The length of `signed`, 1,048,572, and then its bytes.
        assert!(!next(&mut incoming, &[0xfc, 0xff, 0x3f]));
        assert!(next(&mut incoming, &vec![7; 1_048_572]));
        assert_eq!(incoming.unfinished.held.len(), 1_048_580);
        assert!(!next(&mut incoming, &[]));
        assert_eq!(incoming.unfinished.held.capacity(), 0);
    }
    /// A `Vec` that grows as it likes ends at 2,097,152 bytes when the reads are small.
    #[test]
    fn inv_5_the_buffer_never_has_more_room_than_its_frame() {
        let signed = vec![7; 1_048_572];
        let mut stream = Vec::new();
        let frame = VaultToEdge::KeyBundle(crate::KeyBundle { signed: &signed });
        assert_eq!(frame.write(&mut stream), Ok(()));
        for size in [1, 7, 4_096, stream.len()] {
            let mut incoming = Incoming::new();
            let mut frames = 0;
            for read in stream.chunks(size) {
                frames += usize::from(next(&mut incoming, read));
                let held = &incoming.unfinished.held;
                assert!(held.capacity() <= 1_048_580, "reads of {size}");
                // It follows the bytes that came, not the number of reads.
                assert!(held.capacity() < 2 * held.len(), "reads of {size}");
            }
            assert_eq!(frames, 1);
            assert!(!next(&mut incoming, &[]));
            assert_eq!(incoming.unfinished.held.capacity(), 0);
        }
    }

    /// The line with the type does not compile if the wipe is taken out. That the memory is wiped, no test can
    /// see without `unsafe`.
    #[test]
    fn inv_5_the_largest_directory_is_held_in_a_wiped_buffer_of_its_own_size() {
        let signed = vec![7; crate::LARGEST_DIRECTORY];
        let frame = VaultToEdge::Directory(crate::Directory { signed: &signed });
        let mut stream = Vec::new();
        assert_eq!(frame.write(&mut stream), Ok(()));
        for size in [1, 7, 4_096, stream.len()] {
            let mut incoming = Incoming::new();
            let mut came = 0;
            for read in stream.chunks(size) {
                let mut input = read;
                let mut budget = Budget::new(LARGEST_FRAME);
                let next = incoming.next(&mut input, Duration::ZERO, &mut budget);
                if let Some(next) = next.unwrap() {
                    assert!(next == frame, "reads of {size}");
                    came += 1;
                }
                let held: &Zeroizing<Vec<u8>> = &incoming.unfinished.held;
                assert!(held.capacity() <= stream.len(), "reads of {size}");
                assert!(held.capacity() < 2 * held.len(), "reads of {size}");
            }
            assert_eq!(came, 1);
            assert!(!next(&mut incoming, &[]));
            assert_eq!(incoming.unfinished.held.capacity(), 0);
        }
    }
}
