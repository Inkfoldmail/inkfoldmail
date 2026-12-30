#![forbid(unsafe_code)]
//! The bounded reader of the edge's frames (card T17b1), through the public interface only. The memory itself is tested
//! in the module.

use std::fmt::Debug;
use std::time::Duration;

use inkfold_evp::{
    Arriving, AuditHead, Budget, Deliver, DeliverPiece, EdgeToVault, FrameError, LARGEST_FRAME,
    Records, SubmissionKey, Uuid,
};
use proptest::collection::vec;
use proptest::prelude::*;

const MIB: usize = 1 << 20;
const PING: [u8; 5] = [0, 0, 0, 1, 0x06];
const STOP: [u8; 5] = [0, 0, 0, 1, 0x08];

fn at(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}

fn budget() -> Budget {
    Budget::new(LARGEST_FRAME)
}

fn written(frame: EdgeToVault) -> Vec<u8> {
    let mut out = Vec::new();
    assert_eq!(frame.write(&mut out), Ok(()));
    out
}

/// `lens`: `pkesk`, `envelope`, `seipd`, `previews`.
fn deliver(lens: [u32; 4]) -> Vec<u8> {
    written(EdgeToVault::Deliver(Deliver {
        delivery_id: [1; 16],
        account: Uuid([2; 16]),
        routing: &[3; 5],
        seal_epoch: 4,
        lens,
        edge_sig: [[5; 32]; 2],
    }))
}

fn piece(size: usize) -> Vec<u8> {
    let bytes = &vec![6; size];
    written(EdgeToVault::DeliverPiece(DeliverPiece { bytes }))
}

/// The four bytes of `len` and the type byte.
fn header(len: u32, kind: u8) -> [u8; 5] {
    let [a, b, c, d] = len.to_be_bytes();
    [a, b, c, d, kind]
}

/// A reader that was given these bytes, all at the time 0.
fn after(mut stream: &[u8]) -> Arriving {
    let mut arriving = Arriving::new();
    while !stream.is_empty() {
        give(&mut arriving, &mut stream, 0);
    }
    arriving
}

/// One call. Whether a frame came.
fn give(arriving: &mut Arriving, input: &mut &[u8], now: u64) -> bool {
    let counted = arriving.next(input, at(now), true, &mut budget());
    assert!(counted.is_ok());
    matches!(counted, Ok(Some(_)))
}

/// What a frame said: its bytes, `taken`, `over_limits` and `whole`.
type Said = (Vec<u8>, usize, bool, bool);

/// The counter over the whole stream, and the error, if one came.
fn from_one_buffer(mut stream: &[u8]) -> (Vec<Said>, Option<FrameError>) {
    let (mut records, mut all) = (Records::new(), Vec::new());
    loop {
        match records.read(stream, &mut budget()) {
            Ok(Some(it)) => {
                stream = &stream[it.taken..];
                all.push((written(it.frame), it.taken, it.over_limits, it.whole));
            }
            Ok(None) => return (all, None),
            Err(error) => return (all, Some(error)),
        }
    }
}

/// The reader over the stream in reads that end at `cuts`.
fn in_reads(stream: &[u8], cuts: &[usize]) -> (Vec<Said>, Option<FrameError>) {
    let mut cuts: Vec<_> = cuts.iter().map(|cut| cut % (stream.len() + 1)).collect();
    cuts.extend([0, stream.len()]);
    cuts.sort_unstable();
    let (mut arriving, mut all) = (Arriving::new(), Vec::new());
    for ends in cuts.windows(2) {
        let mut input = &stream[ends[0]..ends[1]];
        loop {
            let mut budget = budget();
            match arriving.next(&mut input, at(0), true, &mut budget) {
                Ok(Some(it)) => {
                    // It pays once, although the header is looked at twice.
                    assert_eq!(budget.remaining(), LARGEST_FRAME - it.taken);
                    all.push((written(it.frame), it.taken, it.over_limits, it.whole));
                }
                Ok(None) => {
                    assert_eq!(budget.remaining(), LARGEST_FRAME);
                    assert_eq!(input, []);
                    break;
                }
                Err(error) => return (all, Some(error)),
            }
        }
    }
    (all, None)
}

/// A record in order: its frames, with a stop in the place of the piece `stop` if it has so many, and in front of each
/// frame perhaps another one.
fn record() -> impl Strategy<Value = Vec<Vec<u8>>> {
    let len = || prop_oneof![Just(0), 0..300_u32, 65_530..65_545_u32];
    // The second is over the limits. It is stopped early.
    let lens = prop_oneof![
        4 => [len(), len(), len(), len()],
        1 => Just([1 << 20, 1, 0, 0]),
    ];
    (lens, 0..5_usize, vec(0..4_u8, 6)).prop_map(|(lens, stop, between)| {
        let mut frames = vec![deliver(lens)];
        let parts = vec![0; lens.iter().sum::<u32>() as usize];
        let pieces = parts.chunks(65_536).map(<[u8]>::len);
        let stopped = stop < pieces.len();
        frames.extend(pieces.take(stop).map(piece));
        if stopped {
            frames.push(STOP.to_vec());
        }
        let mut all = Vec::new();
        for (frame, between) in frames.into_iter().zip(between) {
            match between {
                0 => all.push(PING.to_vec()),
                1 => all.push(written(EdgeToVault::AuditHead(AuditHead {
                    seq: 7,
                    hash: [8; 32],
                }))),
                2 => all.push(written(EdgeToVault::SubmissionKey(SubmissionKey {
                    signed: &[9; 200],
                }))),
                _ => {}
            }
            all.push(frame);
        }
        all
    })
}

/// Frames in any order, and bytes that are none.
fn chunk() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        4 => (0..3_u32, 0..3_u32).prop_map(|(a, b)| deliver([a, 0, b, 0])),
        6 => (1..6_usize).prop_map(piece),
        1 => Just(STOP.to_vec()),
        1 => Just(PING.to_vec()),
        1 => (0..120_u32, 0..10_u8).prop_map(|(len, kind)| header(len, kind).to_vec()),
        1 => vec(any::<u8>(), 0..20),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn frames_that_are_cut_anywhere_are_the_same_frames(
        records in vec(record(), 0..4),
        cuts in vec(any::<usize>(), 0..12),
    ) {
        let sent = records.concat();
        let stream = sent.concat();
        let (got, error) = in_reads(&stream, &cuts);
        prop_assert_eq!(error, None);
        prop_assert!(got.iter().map(|said| &said.0).eq(&sent));
        prop_assert!(got == from_one_buffer(&stream).0);
    }
}

proptest! {
    #[test]
    fn inv_5_any_bytes_get_the_answer_of_one_buffer_however_they_are_cut(
        chunks in vec(chunk(), 0..8),
        cuts in vec(any::<usize>(), 0..8),
    ) {
        let stream = chunks.concat();
        prop_assert!(in_reads(&stream, &cuts) == from_one_buffer(&stream));
    }
}

/// Given byte by byte, each is refused at the first byte that shows it.
#[test]
fn inv_5_a_refused_header_leaves_what_is_behind_it() {
    let (nothing, open) = (Vec::new(), deliver([0, 0, 65_537, 0]));
    let last_is_due = [open.clone(), piece(65_536)].concat();
    let mut cases = vec![
        // Row 1.
        (&nothing, header(0, 0x02), 4, FrameError::Length),
        (&nothing, header(1_048_577, 0x04), 4, FrameError::Length),
        (&nothing, header(33, 0x82), 5, FrameError::WrongDirection),
        (&nothing, header(33, 0x0a), 5, FrameError::UnknownType),
        // Row 2.
        (&open, header(103, 0x02), 5, FrameError::Order),
        (&nothing, header(3, 0x07), 5, FrameError::Order),
        (&nothing, header(1, 0x08), 5, FrameError::Order),
        // Row 3: 65,540 and 3 are due.
        (&open, header(65_539, 0x07), 5, FrameError::Length),
        (&last_is_due, header(4, 0x07), 5, FrameError::Length),
    ];
    // One below the smallest and one above the largest `len` of each type.
    for (kind, smallest, largest) in [
        (0x01, 2, 4),
        (0x02, 103, 65_543),
        (0x03, 35, 44),
        (0x04, 2, 1_048_576),
        (0x05, 34, 43),
        (0x06, 1, 1),
        (0x07, 3, 65_540),
        (0x08, 1, 1),
        (0x09, 18, 27),
    ] {
        for len in [smallest - 1, largest + 1] {
            let bytes = if (1..=1_048_576).contains(&len) { 5 } else { 4 };
            cases.push((&nothing, header(len, kind), bytes, FrameError::Length));
        }
    }
    for (before, header, bytes, error) in cases {
        let mut arriving = after(before);
        for byte in &header[..bytes - 1] {
            assert!(!give(&mut arriving, &mut &[*byte][..], 0), "{header:?}");
        }
        let mut last = &header[bytes - 1..bytes];
        let answer = arriving.next(&mut last, at(0), true, &mut budget());
        assert!(answer == Err(error), "{header:?}");

        // In one read with what follows, no byte behind the header is taken.
        let stream = [&header[..], &vec![0; MIB]].concat();
        let mut input = &stream[..];
        let mut arriving = after(before);
        let answer = arriving.next(&mut input, at(0), true, &mut budget());
        assert!(answer == Err(error), "{header:?}");
        assert_eq!(input.len(), MIB, "{header:?}");
    }
}

#[test]
fn inv_5_a_deliver_that_may_not_begin_is_refused_at_five_bytes() {
    let fifth = deliver([0; 4]);
    let mut input = &fifth[..];
    let mut arriving = Arriving::new();
    assert!(arriving.next(&mut input, at(0), false, &mut budget()) == Err(FrameError::Order));
    assert_eq!(input.len(), fifth.len() - 5);

    let mut arriving = Arriving::new();
    for byte in &fifth[..4] {
        assert!(arriving.next(&mut &[*byte][..], at(0), false, &mut budget()) == Ok(None));
    }
    let answer = arriving.next(&mut &fifth[4..5], at(0), false, &mut budget());
    assert!(answer == Err(FrameError::Order));

    // A wrong `len` comes first: row 1 before row 2.
    let answer = Arriving::new()
        .next(&mut &header(102, 0x02)[..], at(0), false, &mut budget())
        .err();
    assert_eq!(answer, Some(FrameError::Length));
}

#[test]
fn a_deliver_that_has_begun_and_every_other_frame_pass_when_none_may_begin() {
    let first = deliver([0, 0, 65_537, 0]);
    let mut arriving = Arriving::new();
    assert!(!give(&mut arriving, &mut &first[..6], 0));
    let frames = [
        first[6..].to_vec(),
        piece(65_536),
        PING.to_vec(),
        STOP.to_vec(),
    ];
    for frame in frames {
        let mut input = &frame[..];
        let counted = arriving.next(&mut input, at(0), false, &mut budget());
        assert!(counted.unwrap().is_some());
        assert_eq!(input, []);
    }
}

#[test]
fn a_frame_is_owed_since_its_first_byte() {
    let mut arriving = Arriving::new();
    assert_eq!(arriving.owed_since(), None);
    assert!(!give(&mut arriving, &mut &[][..], 1));
    assert_eq!(arriving.owed_since(), None);
    for (now, byte) in (2..).zip(&PING[..4]) {
        assert!(!give(&mut arriving, &mut &[*byte][..], now));
        assert_eq!(arriving.owed_since(), Some(at(2)));
    }
    assert!(give(&mut arriving, &mut &PING[4..], 9));
    assert_eq!(arriving.owed_since(), None);
}

/// E3 of SCR-054: three pieces.
#[test]
fn other_frames_do_not_restart_the_time_of_a_record() {
    let mut arriving = Arriving::new();
    let first = deliver([3, 4, 131_070, 0]);
    assert!(!give(&mut arriving, &mut &first[..50], 1));
    assert_eq!(arriving.owed_since(), Some(at(1)));
    assert!(give(&mut arriving, &mut &first[50..], 10));
    assert_eq!(arriving.owed_since(), Some(at(10)));

    let full = piece(65_536);
    // A piece that has begun does not restart it either. Its end does.
    assert!(!give(&mut arriving, &mut &full[..9], 40));
    assert_eq!(arriving.owed_since(), Some(at(10)));
    assert!(give(&mut arriving, &mut &full[9..], 60));
    assert_eq!(arriving.owed_since(), Some(at(60)));

    assert!(!give(&mut arriving, &mut &PING[..2], 118));
    assert_eq!(arriving.owed_since(), Some(at(60)));
    assert!(give(&mut arriving, &mut &PING[2..], 119));
    assert_eq!(arriving.owed_since(), Some(at(60)));

    assert!(give(&mut arriving, &mut &full[..], 120));
    assert_eq!(arriving.owed_since(), Some(at(120)));
    assert!(give(&mut arriving, &mut &piece(5)[..], 130));
    assert_eq!(arriving.owed_since(), None);
}

#[test]
fn nothing_is_owed_after_a_record_that_ended() {
    // One byte over the 1 MiB of `pkesk` and `envelope`: 16 full pieces and one byte.
    let mut over = deliver([1 << 20, 1, 0, 0]);
    over.extend(piece(65_536).repeat(16));
    let still_open = after(&over);
    assert_eq!(still_open.owed_since(), Some(at(0)));
    over.extend(piece(1));

    let whole = [deliver([1, 2, 3, 4]), piece(10)].concat();
    let stopped = [deliver([1, 2, 3, 4]), STOP.to_vec()].concat();
    for stream in [whole, deliver([0; 4]), stopped, over] {
        assert_eq!(after(&stream).owed_since(), None);
    }
}

#[test]
fn inv_7_a_reader_has_no_debug() {
    /// Has `has_none` for a type without `Debug` only: with one, two impls fit and this does not compile.
    trait NoDebug<A> {
        fn has_none() {}
    }
    impl<T> NoDebug<()> for T {}
    impl<T: Debug> NoDebug<u8> for T {}
    <Arriving as NoDebug<_>>::has_none();
}
