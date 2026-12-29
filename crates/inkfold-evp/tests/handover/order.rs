//! Which frame may come when: SCR-051, sections 10 and 11, and its tests 9 and 10. The numbers are literals.

use inkfold_evp::{
    Budget, CONNECTION_BUDGET, EdgeSig, LARGEST_MESSAGE, LARGEST_PIECE, LARGEST_PKESK_AND_ENVELOPE,
    LARGEST_RECORD, MOST_RECORDS, Order, Piece, Record, SessionToSpool, SpoolRefusal, Uuid,
    Verdict,
};

use crate::{A, COMMIT, D, EDGE_SIG, PIECE, RECORD, framed};

const SIGNATURE: SessionToSpool = SessionToSpool::EdgeSig(EdgeSig {
    edge_sig: [[0x55; 32]; 2],
});
const BAD_RECORD: Verdict = Verdict::Refuse(SpoolRefusal::BadRecord);
const NO_ROOM: Verdict = Verdict::Refuse(SpoolRefusal::NoRoom);

/// The lengths are those of `pkesk`, `envelope`, `seipd` and `previews`.
fn record(lengths: [u32; 4]) -> SessionToSpool<'static> {
    let [pkesk_len, envelope_len, seipd_len, previews_len] = lengths;
    SessionToSpool::Record(Record {
        delivery_id: D,
        account: Uuid(A),
        routing: &[],
        seal_epoch: 0,
        pkesk_len,
        envelope_len,
        seipd_len,
        previews_len,
    })
}

/// A piece of so many bytes, all from one buffer.
fn piece(size: usize) -> SessionToSpool<'static> {
    static BYTES: [u8; 65_537] = [0x55; 65_537];
    SessionToSpool::Piece(Piece {
        bytes: &BYTES[..size],
    })
}

/// Asks for each frame, all of which are in order.
fn go_on(order: &mut Order, frames: &[SessionToSpool]) {
    for (place, frame) in frames.iter().enumerate() {
        assert!(order.next(frame) == Verdict::GoOn, "frame {place}");
    }
}

/// So many whole records of 64 MiB each, 1,024 pieces: eight are the largest message.
fn records_of_64_mib(order: &mut Order, count: usize) {
    for _ in 0..count {
        go_on(order, &[record([0, 0, 67_108_864, 0])]);
        go_on(order, &[piece(65_536)].repeat(1024));
        go_on(order, &[SIGNATURE]);
    }
}

fn empty_records(order: &mut Order, count: usize) {
    go_on(order, &[record([0; 4]), SIGNATURE].repeat(count));
}

/// The answer to one `Record` at the start of a connection.
fn first_record(lengths: [u32; 4]) -> Verdict {
    Order::new().next(&record(lengths))
}

/// The grammar is written out: `0` and `1` begin a record of so many bytes, `p` is a piece of one byte, `s` a
/// signature and `c` the end. Up to six frames there are these five messages and no other.
#[test]
fn only_whole_messages_pass() {
    const WHOLE: [&str; 5] = ["0sc", "1psc", "0s0sc", "0s1psc", "1ps0sc"];
    let mut passed = Vec::new();
    let mut sequences = vec![String::new()];
    for _ in 0..6 {
        sequences = sequences
            .iter()
            .flat_map(|start| "01psc".chars().map(move |next| format!("{start}{next}")))
            .collect();
        for sequence in &sequences {
            let mut order = Order::new();
            let mut commit = None;
            // As the caller does it: nothing is asked behind a `Commit` or a refusal.
            for (place, letter) in sequence.chars().enumerate() {
                let frame = match letter {
                    '0' => record([0; 4]),
                    '1' => record([0, 0, 1, 0]),
                    'p' => piece(1),
                    's' => SIGNATURE,
                    _ => SessionToSpool::Commit,
                };
                let verdict = order.next(&frame);
                if verdict != Verdict::GoOn {
                    assert!(verdict == Verdict::Close, "{sequence}");
                    break;
                }
                if letter == 'c' {
                    commit = Some(place + 1);
                    break;
                }
            }
            // What stands behind the `Commit` has no part in it.
            let whole = WHOLE.iter().find(|whole| sequence.starts_with(**whole));
            assert_eq!(commit, whole.map(|whole| whole.len()), "{sequence}");
            if commit == Some(sequence.len()) {
                passed.push(sequence.clone());
            }
        }
    }
    passed.sort_unstable();
    let mut whole = WHOLE;
    whole.sort_unstable();
    assert_eq!(passed, whole);
}

/// The caller reads with one budget, asks for each frame, and stops at the `Commit`.
#[test]
fn bytes_behind_the_commit_do_not_change_the_result() {
    let message = [
        framed(RECORD, &[&D, &A, &[0, 0, 3, 4, 5, 0]]),
        framed(PIECE, &[&[12], &[0x55; 12]]),
        framed(EDGE_SIG, &[&[0x55; 64]]),
        framed(COMMIT, &[]),
    ]
    .concat();
    let behind = [
        vec![],
        vec![0; 9],
        framed(COMMIT, &[]),
        framed(RECORD, &[&D, &A, &[0; 6]]),
    ];
    for behind in behind {
        let input = [&*message, &behind].concat();
        let mut budget = Budget::new(CONNECTION_BUDGET);
        let mut order = Order::new();
        let mut at = 0;
        loop {
            let Ok(Some((frame, taken))) = SessionToSpool::read(&input[at..], &mut budget) else {
                panic!("no frame at {at}");
            };
            at += taken;
            assert!(order.next(&frame) == Verdict::GoOn, "{at}");
            if frame == SessionToSpool::Commit {
                break;
            }
        }
        assert_eq!(at, message.len());
        assert_eq!(budget.remaining(), CONNECTION_BUDGET - message.len());
    }
}

/// The caller must not ask again. If it does, a mistake is harmless.
#[test]
fn after_the_end_every_frame_closes() {
    let starts: [(&[SessionToSpool], SessionToSpool, Verdict); 3] = [
        (
            &[record([0; 4]), SIGNATURE],
            SessionToSpool::Commit,
            Verdict::GoOn,
        ),
        (&[], SIGNATURE, Verdict::Close),
        (&[], record([0, 1_048_577, 0, 0]), BAD_RECORD),
    ];
    for (start, last, verdict) in starts {
        for next in [record([0; 4]), piece(1), SIGNATURE, SessionToSpool::Commit] {
            let mut order = Order::new();
            go_on(&mut order, start);
            assert!(order.next(&last) == verdict);
            assert!(order.next(&next) == Verdict::Close);
            assert!(order.next(&record([0; 4])) == Verdict::Close);
        }
    }
}

#[test]
fn a_record_has_its_bytes_in_full_pieces_and_a_rest() {
    let cases: [(u32, &[usize]); 5] = [
        (0, &[]),
        (65_535, &[65_535]),
        (65_536, &[65_536]),
        (65_537, &[65_536, 1]),
        (131_072, &[65_536, 65_536]),
    ];
    for (size, pieces) in cases {
        // Up to the piece with this number the record is in order.
        let begun = |count: usize| {
            let mut order = Order::new();
            go_on(&mut order, &[record([0, 0, size, 0])]);
            for size in &pieces[..count] {
                go_on(&mut order, &[piece(*size)]);
            }
            order
        };
        for (place, right) in pieces.iter().enumerate() {
            for wrong in [0, right - 1, right + 1] {
                let verdict = begun(place).next(&piece(wrong));
                assert!(verdict == Verdict::Close, "{size}: {wrong} at {place}");
            }
            // Bytes are still to come.
            for early in [SIGNATURE, SessionToSpool::Commit, record([0; 4])] {
                assert!(begun(place).next(&early) == Verdict::Close, "{size}");
            }
        }
        // All bytes are there: no piece fits any more, an empty one neither.
        for more in [0, 1, 65_536] {
            let verdict = begun(pieces.len()).next(&piece(more));
            assert!(verdict == Verdict::Close, "{size}: {more} behind the last");
        }
        let mut order = begun(pieces.len());
        go_on(&mut order, &[SIGNATURE, SessionToSpool::Commit]);
    }
}

/// Where one part ends and the next begins does not show in the pieces.
#[test]
fn a_piece_crosses_from_one_part_into_the_next() {
    let mut order = Order::new();
    let frames = [
        record([3, 40_000, 40_000, 7]),
        piece(65_536),
        piece(14_474),
        SIGNATURE,
        SessionToSpool::Commit,
    ];
    go_on(&mut order, &frames);
}

#[test]
fn pkesk_and_envelope_have_1048576_bytes_together() {
    for (pkesk, envelope) in [(1_048_576, 0), (0, 1_048_576), (1_048_575, 1)] {
        let verdict = first_record([pkesk, envelope, 0, 0]);
        assert!(verdict == Verdict::GoOn, "{pkesk} {envelope}");
    }
    for (pkesk, envelope) in [
        (1_048_576, 1),
        (1, 1_048_576),
        (0, 1_048_577),
        (1_048_577, 0),
        // These would pass if the sum lost its 33rd bit.
        (u32::MAX, 1),
        (1, u32::MAX),
        (u32::MAX, u32::MAX),
    ] {
        let verdict = first_record([pkesk, envelope, 0, 0]);
        assert!(verdict == BAD_RECORD, "{pkesk} {envelope}");
    }
    assert!(first_record([0, 0, 1_048_577, 0]) == Verdict::GoOn);
    assert!(first_record([0, 0, 0, 1_048_577]) == Verdict::GoOn);
}

#[test]
fn a_record_has_75497472_bytes() {
    for lengths in [
        [0, 0, 75_497_472, 0],
        [0, 0, 0, 75_497_472],
        [524_288, 524_288, 74_448_895, 1],
    ] {
        assert!(first_record(lengths) == Verdict::GoOn, "{lengths:?}");
    }
    for lengths in [
        [0, 0, 75_497_473, 0],
        [0, 0, 0, 75_497_473],
        [1, 0, 75_497_472, 0],
        [0, 1, 75_497_472, 0],
        [524_288, 524_288, 74_448_896, 1],
        [0, 0, u32::MAX, 1],
        [0, 0, 1, u32::MAX],
        [u32::MAX; 4],
    ] {
        assert!(first_record(lengths) == BAD_RECORD, "{lengths:?}");
    }
}

#[test]
fn a_message_has_536870912_bytes() {
    let mut order = Order::new();
    records_of_64_mib(&mut order, 8);
    empty_records(&mut order, 1);
    go_on(&mut order, &[SessionToSpool::Commit]);

    // One byte more, in each of the four lengths.
    for place in 0..4 {
        let mut lengths = [0; 4];
        lengths[place] = 1;
        let mut order = Order::new();
        records_of_64_mib(&mut order, 8);
        assert!(order.next(&record(lengths)) == NO_ROOM, "{place}");
    }
    let mut order = Order::new();
    records_of_64_mib(&mut order, 7);
    assert!(order.next(&record([0, 0, 67_108_864, 1])) == NO_ROOM);
}

#[test]
fn a_message_has_1_to_100_records() {
    assert!(Order::new().next(&SessionToSpool::Commit) == Verdict::Close);
    let mut order = Order::new();
    empty_records(&mut order, 100);
    go_on(&mut order, &[SessionToSpool::Commit]);
    let mut order = Order::new();
    empty_records(&mut order, 100);
    assert!(order.next(&record([0; 4])) == BAD_RECORD);
}

/// For each pair of rows of the card's table; three of them give one code, so that only the code can be seen.
#[test]
fn of_two_faults_the_earlier_row_wins() {
    // An open record goes before every fault of the `Record` inside it.
    let mut order = Order::new();
    empty_records(&mut order, 99);
    go_on(&mut order, &[record([0; 4])]);
    assert!(order.next(&record([0; 4])) == Verdict::Close);
    for lengths in [[0, 1_048_577, 0, 0], [0, 0, 75_497_473, 0]] {
        let mut order = Order::new();
        go_on(&mut order, &[record([0; 4])]);
        assert!(order.next(&record(lengths)) == Verdict::Close);
    }
    let mut order = Order::new();
    records_of_64_mib(&mut order, 8);
    go_on(&mut order, &[record([0; 4])]);
    assert!(order.next(&record([1, 0, 0, 0])) == Verdict::Close);

    // The 101st, with each of the other three.
    for lengths in [[0, 1_048_577, 0, 0], [0, 0, 75_497_473, 0], [0, 0, 1, 0]] {
        let mut order = Order::new();
        records_of_64_mib(&mut order, 8);
        empty_records(&mut order, 92);
        assert!(order.next(&record(lengths)) == BAD_RECORD, "{lengths:?}");
    }

    // Too much under `pkesk` and `envelope`, and too much in all.
    assert!(first_record([0, 1_048_577, 75_497_472, 0]) == BAD_RECORD);

    // Either of the two, in a message that is full.
    for lengths in [[0, 1_048_577, 0, 0], [0, 0, 75_497_473, 0]] {
        let mut order = Order::new();
        records_of_64_mib(&mut order, 8);
        assert!(order.next(&record(lengths)) == BAD_RECORD, "{lengths:?}");
    }
}

#[test]
fn the_limits_are_those_of_the_request() {
    assert_eq!(LARGEST_PIECE, 65_536);
    assert_eq!(LARGEST_PKESK_AND_ENVELOPE, 1_048_576);
    assert_eq!(LARGEST_RECORD, 75_497_472);
    assert_eq!(LARGEST_MESSAGE, 536_870_912);
    assert_eq!(MOST_RECORDS, 100);
}

/// 100 records with the longest `routing`, the most pieces, and a 101st `Record`, which gets its code 4.
#[test]
fn inv_5_the_budget_of_a_connection_covers_the_largest_message() {
    // 8,192 full pieces; and since a record ends in one piece that may be short, one more for each but one.
    let pieces = 536_870_912 / 65_536 + 99;
    assert_eq!(pieces, 8_291);
    let sum = 100 * 65_483 + 536_870_912 + pieces * 8 + 100 * 69 + 5 + 65_483;
    assert_eq!(sum, 543_557_928);
    assert_eq!(CONNECTION_BUDGET, sum);
}
