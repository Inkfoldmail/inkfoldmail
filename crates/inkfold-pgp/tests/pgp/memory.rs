//! What the crate holds is what it has read and not yet written. Both ends are counted.

use std::cell::Cell;
use std::io::{self, Read, Write};

use inkfold_pgp::{open_message, seal_message};

use crate::support::{account, budget, certificate, secret};

const MESSAGE: u64 = 50 << 20;
/// The most measured is 197 KiB, for sealing.
const BOUND: u64 = 256 << 10;

#[derive(Default)]
struct Held {
    read: Cell<u64>,
    written: Cell<u64>,
    most: Cell<u64>,
}

struct Source<'a, R>(R, &'a Held);

impl<R: Read> Read for Source<'_, R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let count = self.0.read(out)?;
        let held = self.1;
        held.read.set(held.read.get() + count as u64);
        let now = held.read.get().saturating_sub(held.written.get());
        held.most.set(held.most.get().max(now));
        Ok(count)
    }
}

struct Sink<'a, W>(W, &'a Held);

impl<W: Write> Write for Sink<'_, W> {
    fn write(&mut self, part: &[u8]) -> io::Result<usize> {
        self.1.written.set(self.1.written.get() + part.len() as u64);
        self.0.write_all(part)?;
        Ok(part.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

/// Accepts only the letter that the message is made of.
struct OnlyX;

impl Write for OnlyX {
    fn write(&mut self, part: &[u8]) -> io::Result<usize> {
        assert!(part.iter().all(|byte| *byte == b'x'));
        Ok(part.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn fifty_mebibytes_pass_through_a_quarter_of_one() {
    let sealing = Held::default();
    let mut seipd = Vec::new();
    let pkesk = seal_message(
        &certificate(account()),
        false,
        Source(io::repeat(b'x').take(MESSAGE), &sealing),
        &mut Sink(&mut seipd, &sealing),
    )
    .unwrap();
    assert_eq!(sealing.read.get(), MESSAGE);

    let opening = Held::default();
    open_message(
        &pkesk,
        Source(&seipd[..], &opening),
        &secret(account()),
        &mut Sink(OnlyX, &opening),
        &mut budget(),
    )
    .unwrap();
    assert_eq!(opening.written.get(), MESSAGE);

    println!(
        "held: {} sealing, {} opening",
        sealing.most.get(),
        opening.most.get()
    );
    assert!(sealing.most.get() <= BOUND);
    assert!(opening.most.get() <= BOUND);
}
