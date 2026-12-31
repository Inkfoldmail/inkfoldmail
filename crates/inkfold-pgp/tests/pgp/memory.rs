//! What the crate holds is what it has read and not yet written. Both ends are counted. The pad is
//! drawn inside: the unit test in `src/body/tests.rs` counts it.

use std::cell::Cell;
use std::io::{self, Read, Write};

use inkfold_pgp::{open_message, seal_message, smallest_body};

use crate::support::{account, budget, certificate, secret};

const MESSAGE: u64 = 50 << 20;
/// The largest bucket, and the longest message that it holds (SCR-138).
const BUCKET: u64 = 64 << 20;
const LONGEST: u64 = 67_092_404;
/// Measured: 64 KiB sealing, 160 KiB opening.
const BOUND: u64 = 256 << 10;

#[derive(Default)]
struct Held {
    read: Cell<u64>,
    written: Cell<u64>,
    most: Cell<u64>,
    /// The most while fewer than `MESSAGE` bytes were written: when opening, no pad is in it.
    early: Cell<u64>,
}

struct Source<'a, R>(R, &'a Held);

impl<R: Read> Read for Source<'_, R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let count = self.0.read(out)?;
        let held = self.1;
        held.read.set(held.read.get() + count as u64);
        let now = held.read.get().saturating_sub(held.written.get());
        held.most.set(held.most.get().max(now));
        if held.written.get() < MESSAGE {
            held.early.set(held.early.get().max(now));
        }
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

/// Seals `message` bytes into the largest bucket and opens them. Gives the most held on each side, and
/// then the most held opening before `MESSAGE` bytes were written.
fn through(message: u64) -> (u64, u64, u64) {
    let sealing = Held::default();
    let mut seipd = Vec::new();
    let prepared = seal_message(&certificate(account()), false, message, BUCKET).unwrap();
    let pkesk = prepared.pkesk().to_vec();
    prepared
        .write_body(
            Source(io::repeat(b'x').take(message), &sealing),
            &mut Sink(&mut seipd, &sealing),
        )
        .unwrap();
    assert_eq!(sealing.read.get(), message);
    assert_eq!(seipd.len() as u64, BUCKET);

    let opening = Held::default();
    open_message(
        &pkesk,
        Source(&seipd[..], &opening),
        &secret(account()),
        &mut Sink(OnlyX, &opening),
        &mut budget(),
    )
    .unwrap();
    assert_eq!(opening.written.get(), message);

    println!(
        "held: {} sealing, {} opening, {} opening before {MESSAGE} bytes",
        sealing.most.get(),
        opening.most.get(),
        opening.early.get()
    );
    (sealing.most.get(), opening.most.get(), opening.early.get())
}

#[test]
fn fifty_mebibytes_pass_through_a_quarter_of_one() {
    let (sealing, opening, early) = through(MESSAGE);
    assert!(sealing <= BOUND);
    // The pad is read and thrown away: what was read is then far ahead of what was written.
    assert!(opening <= BUCKET - MESSAGE + BOUND);
    // While the message is still coming out, the pad is not in the count.
    assert!(early <= BOUND);
}

#[test]
fn the_longest_message_is_held_no_more_than_a_quarter_of_a_mebibyte() {
    assert_eq!(smallest_body(LONGEST), Some(BUCKET));
    let (sealing, opening, _) = through(LONGEST);
    assert!(sealing <= BOUND);
    assert!(opening <= BOUND);
}
