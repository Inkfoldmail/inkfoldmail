//! Reading packets within a budget.

use std::cell::Cell;
use std::io::{self, BufRead, Read};

use pgp::composed::PacketBodyReader;
use pgp::packet::PacketParser;

use crate::Error;

/// A reader that charges a byte budget. Errors pass through the library on their way up and lose
/// their cause there, so the cause is also left in `cause`.
pub(crate) struct Metered<'a, R> {
    pub(crate) source: R,
    pub(crate) left: &'a mut u64,
    pub(crate) cause: &'a Cell<Option<Error>>,
}

impl<R: BufRead> BufRead for Metered<'_, R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        let buffer = self.source.fill_buf().inspect_err(|error| {
            self.cause.set(Some(Error::Io(error.kind())));
        })?;
        if buffer.is_empty() {
            return Ok(buffer);
        }
        let allowed = usize::try_from(*self.left)
            .unwrap_or(usize::MAX)
            .min(buffer.len());
        if allowed == 0 {
            self.cause.set(Some(Error::BytesSpent));
            return Err(io::Error::other(Error::BytesSpent));
        }
        Ok(buffer.get(..allowed).unwrap_or_default())
    }

    fn consume(&mut self, amount: usize) {
        *self.left = self.left.saturating_sub(amount as u64);
        self.source.consume(amount);
    }
}

impl<R: BufRead> Read for Metered<'_, R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let count = self.fill_buf()?.read(out)?;
        self.consume(count);
        Ok(count)
    }
}

/// The next packet, or `None` at a clean end of `source`.
pub(crate) fn next_packet<R: BufRead>(
    mut source: R,
    packets_left: &mut u32,
) -> Result<Option<PacketBodyReader<R>>, Error> {
    // The library also reports a header that is cut off as the end, so the end is checked here.
    if at_end(&mut source)? {
        return Ok(None);
    }
    *packets_left = packets_left.checked_sub(1).ok_or(Error::PacketsSpent)?;
    match PacketParser::new(source).next_owned() {
        Some(Ok(packet)) => Ok(Some(packet)),
        _ => Err(Error::Damaged),
    }
}

pub(crate) fn at_end(source: &mut impl BufRead) -> Result<bool, Error> {
    match source.fill_buf() {
        Ok(buffer) => Ok(buffer.is_empty()),
        Err(_) => Err(Error::Damaged),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The library reads mostly through `fill_buf`, so `read` is tested by itself.
    #[test]
    fn read_gives_the_bytes_and_charges_them() {
        let (cause, mut left) = (Cell::new(None), 5);
        let mut source = Metered {
            source: &b"abcdef"[..],
            left: &mut left,
            cause: &cause,
        };
        let mut out = [0; 4];
        assert_eq!(source.read(&mut out).unwrap(), 4);
        assert_eq!(&out, b"abcd");
        assert_eq!(source.read(&mut out).unwrap(), 1);
        assert!(source.read(&mut out).is_err());
        assert_eq!((left, cause.take()), (0, Some(Error::BytesSpent)));
    }
}
