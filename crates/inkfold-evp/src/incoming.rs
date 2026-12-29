//! Puts the vault's frames together from a stream that is cut anywhere, and holds one unfinished frame at most.
//! No I/O and no clock: the caller passes in what it has read, and the time.

use alloc::vec::Vec;
use core::time::Duration;

use crate::{Budget, FrameError, VaultToEdge};

/// `len` and the type byte: all that [`VaultToEdge::read`] needs to refuse a frame before its body.
const HEADER: usize = 5;

/// The bytes of one unfinished frame, and nothing of the next. No `Debug`, as the frames.
///
/// After an error it must not be used again: where the next frame starts is unknown. Close the connection.
#[derive(Default)]
pub struct Incoming {
    held: Vec<u8>,
    /// When the first byte of `held` was taken; `None` once the frame was given.
    began: Option<Duration>,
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
        if self.began.is_none() {
            self.held = Vec::new();
        }
        self.fill(HEADER, input, now);
        if let Some((&[a, b, c, d], [_kind, ..])) = self.held.split_first_chunk() {
            let len = usize::try_from(u32::from_be_bytes([a, b, c, d]));
            let whole = len.map_err(|_| FrameError::Length)?.saturating_add(4);
            if whole > HEADER {
                // It cannot be whole yet, so this costs nothing. It refuses a bad header.
                VaultToEdge::read(&self.held, budget)?;
                self.fill(whole, input, now);
            }
        }
        let frame = VaultToEdge::read(&self.held, budget)?.map(|(frame, _)| frame);
        if frame.is_some() {
            self.began = None;
        }
        Ok(frame)
    }

    /// When the first byte of the unfinished frame was taken. `None` between two frames.
    #[must_use]
    pub fn began(&self) -> Option<Duration> {
        self.began
    }

    /// Moves bytes from the front of `input` until `size` are held or `input` is used up.
    fn fill(&mut self, size: usize, input: &mut &[u8], now: Duration) {
        let missing = size.saturating_sub(self.held.len());
        let (taken, rest) = input.split_at(missing.min(input.len()));
        if !taken.is_empty() {
            self.held.extend_from_slice(taken);
            self.began.get_or_insert(now);
        }
        *input = rest;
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
        assert!(incoming.held.capacity() <= 64);

        // The length of `signed`, 1,048,572, and then its bytes.
        assert!(!next(&mut incoming, &[0xfc, 0xff, 0x3f]));
        assert!(next(&mut incoming, &vec![7; 1_048_572]));
        assert_eq!(incoming.held.len(), 1_048_580);
        assert!(!next(&mut incoming, &[]));
        assert_eq!(incoming.held.capacity(), 0);
    }
}
