#![forbid(unsafe_code)]
#![no_main]
//! Any bytes as frames of both directions, on the link to the vault and on the sockets of `edge-keyd`,
//! `edge-spool` (the hand-over and staging) and `vault-auth`: as they are, and with a right `len` in front, since random bytes rarely carry
//! one. A frame that is accepted costs its bytes and has one form: written again it gives them. The two readers of
//! a first frame on the link take what the link's readers take, and nothing else. The counter over the records
//! takes frame after frame, and the bounded reader over it gives the same from reads of any size.

use std::time::Duration;

use inkfold_evp::{
    Arriving, AuthToCore, Budget, CoreToAuth, EdgeToVault, First, FrameError, Hello, KeydToOut,
    KeydToSession, KeydToSpool, OutToKeyd, Records, SessionToKeyd, SessionToSpool, SpoolToKeyd,
    SpoolToSession, SpoolToStaging, StagingToSpool, VaultToEdge, Welcome,
};
use libfuzzer_sys::fuzz_target;

const BUDGET: usize = 1 << 21;

fn read(input: &[u8]) {
    let mut budget = Budget::new(BUDGET);
    let answer = EdgeToVault::read(input, &mut budget);
    check(input, &budget, answer, |frame, out| frame.write(out));
    let mut budget = Budget::new(BUDGET);
    let answer = VaultToEdge::read(input, &mut budget);
    check(input, &budget, answer, |frame, out| frame.write(out));
    let mut budget = Budget::new(BUDGET);
    let answer = SessionToKeyd::read(input, &mut budget);
    check(input, &budget, answer, |frame, out| frame.write(out));
    let mut budget = Budget::new(BUDGET);
    let answer = KeydToSession::read(input, &mut budget);
    check(input, &budget, answer, |frame, out| frame.write(out));
    let mut budget = Budget::new(BUDGET);
    let answer = OutToKeyd::read(input, &mut budget);
    check(input, &budget, answer, |frame, out| frame.write(out));
    let mut budget = Budget::new(BUDGET);
    let answer = KeydToOut::read(input, &mut budget);
    check(input, &budget, answer, |frame, out| frame.write(out));
    let mut budget = Budget::new(BUDGET);
    let answer = SpoolToKeyd::read(input, &mut budget);
    check(input, &budget, answer, |frame, out| frame.write(out));
    let mut budget = Budget::new(BUDGET);
    let answer = KeydToSpool::read(input, &mut budget);
    check(input, &budget, answer, |frame, out| frame.write(out));
    let mut budget = Budget::new(BUDGET);
    let answer = SessionToSpool::read(input, &mut budget);
    check(input, &budget, answer, |frame, out| frame.write(out));
    let mut budget = Budget::new(BUDGET);
    let answer = SpoolToSession::read(input, &mut budget);
    check(input, &budget, answer, |frame, out| frame.write(out));
    let mut budget = Budget::new(BUDGET);
    let answer = StagingToSpool::read(input, &mut budget);
    check(input, &budget, answer, |frame, out| frame.write(out));
    let mut budget = Budget::new(BUDGET);
    let answer = SpoolToStaging::read(input, &mut budget);
    check(input, &budget, answer, |frame, out| frame.write(out));
    let mut budget = Budget::new(BUDGET);
    let answer = CoreToAuth::read(input, &mut budget);
    check(input, &budget, answer, |frame, out| frame.write(out));
    let mut budget = Budget::new(BUDGET);
    let answer = AuthToCore::read(input, &mut budget);
    check(input, &budget, answer, |frame, out| frame.write(out));
}

fn read_first(input: &[u8]) {
    let by_read = match EdgeToVault::read(input, &mut Budget::new(BUDGET)) {
        Ok(Some((EdgeToVault::Hello(hello), taken))) => Some((hello, taken)),
        _ => None,
    };
    let mut budget = Budget::new(BUDGET);
    let answer = Hello::read_first(input, &mut budget);
    check_first(input, &budget, answer, by_read);
    let by_read = match VaultToEdge::read(input, &mut Budget::new(BUDGET)) {
        Ok(Some((VaultToEdge::Welcome(welcome), taken))) => Some((welcome, taken)),
        _ => None,
    };
    let mut budget = Budget::new(BUDGET);
    let answer = Welcome::read_first(input, &mut budget);
    check_first(input, &budget, answer, by_read);
}

/// Until more bytes are needed or a frame is refused.
fn read_records(mut input: &[u8]) {
    let mut records = Records::new();
    // What the pieces of the open record have still to bring.
    let mut missing = 0;
    loop {
        let mut budget = Budget::new(BUDGET);
        let answer = records.read(input, &mut budget);
        let alone = EdgeToVault::read(input, &mut Budget::new(BUDGET));
        if let Ok(Some(counted)) = &answer {
            assert!(alone == Ok(Some((counted.frame, counted.taken))));
            let mut brings_the_last = false;
            match &counted.frame {
                EdgeToVault::Deliver(record) => {
                    assert_eq!(missing, 0);
                    missing = record.lens.iter().map(|len| u64::from(*len)).sum();
                    brings_the_last = missing == 0;
                }
                EdgeToVault::DeliverPiece(piece) => {
                    let bytes = piece.bytes.len() as u64;
                    assert!((1..=missing).contains(&bytes));
                    missing -= bytes;
                    brings_the_last = missing == 0;
                }
                EdgeToVault::DeliverStop => {
                    assert_ne!(missing, 0);
                    missing = 0;
                }
                _ => {}
            }
            assert_eq!(counted.whole, brings_the_last);
        }
        let taken = answer
            .as_ref()
            .ok()
            .and_then(Option::as_ref)
            .map(|counted| counted.taken);
        let answer = answer.map(|counted| counted.map(|counted| (counted.frame, counted.taken)));
        check(input, &budget, answer, |frame, out| frame.write(out));
        let Some(taken) = taken else { return };
        input = &input[taken..];
    }
}

/// The reader over reads of `size` bytes against the counter over one buffer, until both need more or refuse.
fn read_arriving(input: &[u8], size: usize) {
    let (mut records, mut rest) = (Records::new(), input);
    let mut arriving = Arriving::new();
    for mut read in input.chunks(size) {
        loop {
            let mut budget = Budget::new(BUDGET);
            let answer = arriving.next(&mut read, Duration::ZERO, true, &mut budget);
            if answer == Ok(None) {
                assert!(read.is_empty());
                break;
            }
            assert!(answer == records.read(rest, &mut Budget::new(BUDGET)));
            let Ok(Some(counted)) = answer else { return };
            rest = &rest[counted.taken..];
        }
    }
    // Nothing that one buffer shows was missed.
    assert!(records.read(rest, &mut Budget::new(BUDGET)) == Ok(None));
}

fn check_first<T: PartialEq>(
    input: &[u8],
    budget: &Budget,
    answer: Result<First<T>, FrameError>,
    by_read: Option<(T, usize)>,
) {
    let cost = BUDGET - budget.remaining();
    match answer {
        Ok(First::Frame(frame)) => assert!(by_read == Some((frame, cost))),
        Ok(First::More(more)) => {
            assert!(by_read.is_none());
            assert_eq!(cost, 0);
            assert!((1..=4).contains(&more));
            assert!(input.len() + more <= 8);
        }
        Err(error) => {
            assert!(by_read.is_none());
            assert_ne!(error, FrameError::OverBudget);
            assert!(cost <= input.len().min(8));
        }
    }
}

fn check<T>(
    input: &[u8],
    budget: &Budget,
    answer: Result<Option<(T, usize)>, FrameError>,
    write: impl Fn(&T, &mut Vec<u8>) -> Result<(), FrameError>,
) {
    let cost = BUDGET - budget.remaining();
    match answer {
        Ok(Some((frame, taken))) => {
            assert_eq!(cost, taken);
            let mut again = Vec::new();
            write(&frame, &mut again).unwrap();
            assert_eq!(again, input[..taken]);
        }
        Ok(None) => assert_eq!(cost, 0),
        Err(error) => {
            assert_ne!(error, FrameError::OverBudget);
            assert!(cost <= input.len());
        }
    }
}

fuzz_target!(|input: &[u8]| {
    read(input);
    read_first(input);
    read_records(input);
    let len = u32::try_from(input.len()).unwrap();
    let framed = [&len.to_be_bytes(), input].concat();
    read(&framed);
    read_first(&framed);
    read_records(&framed);
    let size = 1 + usize::from(input.last().copied().unwrap_or_default());
    read_arriving(input, size);
    read_arriving(&framed, size);
});
