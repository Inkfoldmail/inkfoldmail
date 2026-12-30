use std::io::ErrorKind;

use inkfold_evp::{Budget, DeliverPiece, EdgeToVault, LARGEST_FRAME, Records};
use proptest::collection::vec;
use proptest::prelude::*;

use super::*;

/// The four parts, each filled with a byte of its own.
fn parts(lens: [usize; 4]) -> [Vec<u8>; 4] {
    let [pkesk, envelope, seipd, previews] = lens;
    [
        vec![0x11; pkesk],
        vec![0x31; envelope],
        vec![0x21; seipd],
        vec![0x41; previews],
    ]
}

/// Lengths as the frame has them.
fn lens(parts: &[Vec<u8>; 4]) -> [u32; 4] {
    parts.each_ref().map(|part| part.len().try_into().unwrap())
}

/// Sends a record as the frames of a link and reads it back with the codec, as the loop of T17b3 will.
#[track_caller]
fn arrives_whole(parts: &[Vec<u8>; 4]) {
    let mut stream = Vec::new();
    let frame = EdgeToVault::Deliver(deliver(lens(parts)));
    frame.write(&mut stream).unwrap();
    for bytes in parts.concat().chunks(65_536) {
        let frame = EdgeToVault::DeliverPiece(DeliverPiece { bytes });
        frame.write(&mut stream).unwrap();
    }

    let work = Arc::new(Work::default());
    let (take, got) = reads();
    let mut records = Records::new();
    let mut open = None;
    let mut input = &stream[..];
    while !input.is_empty() {
        let mut budget = Budget::new(LARGEST_FRAME);
        let counted = records.read(input, &mut budget).unwrap().unwrap();
        input = &input[counted.taken..];
        match counted.frame {
            EdgeToVault::Deliver(record) => {
                open = Some(first(work.begin(&take, &record, counted.over_limits)));
            }
            EdgeToVault::DeliverPiece(piece) => {
                wait(open.as_mut().unwrap().0.piece(piece.bytes));
            }
            _ => panic!("another frame"),
        }
    }
    let [pkesk, envelope, seipd, _] = parts.clone();
    let whole = Got {
        pkesk,
        envelope,
        seipd,
        ended: true,
    };
    // `==` alone: a failure would print the whole body.
    assert!(next(&got) == whole, "{:?}", lens(parts));
    assert_eq!(wait(open.unwrap().1.outcome()), Outcome::Stored);
}

/// The lengths of the examples of SCR-054. Their `routing` is no routing record, so record 1 of SCR-047 takes its place.
#[test]
fn the_parts_of_the_examples_arrive_by_name() {
    let e1 = [3, 4, 5, 0];
    let e2 = [0; 4];
    let e3 = [3, 4, 131_070, 0];
    let e5 = [3, 4, 5, 2];
    for example in [e1, e2, e3, e5] {
        arrives_whole(&parts(example));
    }
}

/// As the example above, with every byte of a part different, for the order inside a part.
#[test]
fn e5_byte_for_byte() {
    arrives_whole(&[
        vec![0x11, 0x12, 0x13],
        vec![0x31, 0x32, 0x33, 0x34],
        vec![0x21, 0x22, 0x23, 0x24, 0x25],
        vec![0x41, 0x42],
    ]);
}

#[test]
fn the_largest_pkesk_and_envelope_arrive() {
    arrives_whole(&parts([1, 1_048_575, 1, 0]));
}

proptest! {
    #[test]
    fn any_record_in_any_pieces_is_read_as_it_was_sent(
        sent in [vec(any::<u8>(), 0..50), vec(any::<u8>(), 0..50), vec(any::<u8>(), 0..200), vec(any::<u8>(), 0..50)],
        pieces in vec(1_usize..60, 1..20),
        reads in vec(1_usize..60, 1..20),
    ) {
        let (report, got) = mpsc::channel();
        let take = Arc::new(Does(move |_: &Checked, pkesk: &[u8], envelope: &[u8], body: &mut dyn Read| {
            let mut seipd = Vec::new();
            for size in reads.iter().cycle() {
                let mut room = vec![0; *size];
                let count = body.read(&mut room).unwrap();
                if count == 0 {
                    break;
                }
                seipd.extend_from_slice(&room[..count]);
            }
            report.send((pkesk.to_vec(), envelope.to_vec(), seipd)).unwrap();
            Outcome::Stored
        }));
        let work = Arc::new(Work::default());
        let (mut record, mut ending) = first(work.begin(&take, &deliver(lens(&sent)), false));
        let all = sent.concat();
        let mut rest = &all[..];
        for size in pieces.iter().cycle() {
            if rest.is_empty() {
                break;
            }
            let (piece, behind) = rest.split_at(rest.len().min(*size));
            wait(record.piece(piece));
            rest = behind;
        }
        let [pkesk, envelope, seipd, _] = sent;
        prop_assert_eq!(next(&got), (pkesk, envelope, seipd));
        prop_assert_eq!(wait(ending.outcome()), Outcome::Stored);
    }
}

/// A stop and a lost link are the same here: [`Parts`] is dropped.
#[test]
fn a_record_cut_after_any_byte_never_shows_an_end() {
    let sent = parts([3, 4, 5, 2]);
    let bytes = sent.concat();
    for in_one_piece in [false, true] {
        for cut in 0..bytes.len() {
            let work = Arc::new(Work::default());
            let (take, got) = reads();
            let (mut record, mut ending) = first(work.begin(&take, &deliver([3, 4, 5, 2]), false));
            let size = if in_one_piece { cut.max(1) } else { 1 };
            for piece in bytes[..cut].chunks(size) {
                wait(record.piece(piece));
            }
            drop(record);
            assert_eq!(wait(ending.outcome()), TRY_AGAIN, "cut after {cut}");
            drop(take);
            if cut < 7 {
                assert!(got.recv().is_err(), "called after {cut} bytes");
            } else {
                let got = next(&got);
                assert!(!got.ended, "an end after {cut} bytes");
                assert!(got.seipd.len() < 5, "the last byte after {cut} bytes");
            }
            // The place is free: the same record is no copy.
            let (take, got) = reads();
            drop(first(work.begin(&take, &deliver([3, 4, 5, 2]), false)));
            drop(take);
            assert!(got.recv().is_err(), "a call without a byte");
        }
    }
}

#[test]
fn a_body_with_an_error_goes_on_giving_it_and_is_never_stored() {
    let (report, kinds) = mpsc::channel();
    let take = Arc::new(Does(
        move |_: &Checked, _: &[u8], _: &[u8], body: &mut dyn Read| {
            let mut room = [0; 8];
            while body.read(&mut room).is_ok() {}
            for _ in 0..3 {
                report
                    .send(body.read(&mut room).unwrap_err().kind())
                    .unwrap();
            }
            // It takes the error for an end.
            Outcome::Stored
        },
    ));
    // Cut in `seipd`, and in `previews` with the last byte of `seipd` held back.
    for cut in [2, 6] {
        let work = Arc::new(Work::default());
        let (mut record, mut ending) = first(work.begin(&take, &deliver([0, 0, 5, 3]), false));
        for _ in 0..cut {
            wait(record.piece(&[0x21]));
        }
        drop(record);
        assert_eq!(wait(ending.outcome()), TRY_AGAIN);
        for _ in 0..3 {
            assert_eq!(next(&kinds), ErrorKind::ConnectionAborted);
        }
    }
}

#[test]
fn the_last_byte_waits_for_the_end_of_the_previews() {
    let work = Arc::new(Work::default());
    let (take, got) = reads();
    let (mut record, mut ending) = first(work.begin(&take, &deliver([0, 0, 3, 4]), false));
    wait(record.piece(&[1, 2, 3]));
    wait(record.piece(&[4, 4]));
    wait(record.piece(&[4]));
    assert_eq!(now(ending.outcome()), None);
    drop(record);
    let expected = Got {
        pkesk: vec![],
        envelope: vec![],
        seipd: vec![1, 2],
        ended: false,
    };
    assert_eq!(next(&got), expected);
}

#[test]
fn without_a_seipd_the_call_begins_only_when_the_record_is_whole() {
    let work = Arc::new(Work::default());
    let (take, got) = reads();
    let (mut record, mut ending) = first(work.begin(&take, &deliver([1, 1, 0, 2]), false));
    wait(record.piece(&[1, 2, 4]));
    drop(record);
    // No call had begun, so the place is free at this moment.
    assert_eq!(now(ending.outcome()), Some(TRY_AGAIN));
    let (mut record, mut ending) = first(work.begin(&take, &deliver([1, 1, 0, 2]), false));
    wait(record.piece(&[1, 2, 4]));
    wait(record.piece(&[4]));
    assert_eq!(wait(ending.outcome()), Outcome::Stored);
    drop(take);
    let expected = Got {
        pkesk: vec![1],
        envelope: vec![2],
        seipd: vec![],
        ended: true,
    };
    assert_eq!(next(&got), expected);
    assert!(got.recv().is_err(), "a second call");
}

#[test]
fn a_piece_that_is_not_handed_over_loses_the_record() {
    let work = Arc::new(Work::default());
    let (take, calls) = hangs();
    let (mut record, mut ending) = first(work.begin(&take, &deliver([0, 0, 3, 0]), false));
    let call = next(&calls);
    wait(record.piece(&[1]));
    // One piece is on its way already, and the call reads nothing.
    assert_eq!(now(record.piece(&[2])), None);
    assert_eq!(now(record.piece(&[3])), Some(()));
    call.answer.send(Outcome::Stored).unwrap();
    assert_eq!(wait(ending.outcome()), TRY_AGAIN);
}

#[test]
fn more_bytes_than_announced_lose_the_record() {
    let work = Arc::new(Work::default());
    let (take, got) = reads();
    let (mut record, mut ending) = first(work.begin(&take, &deliver([0, 0, 3, 0]), false));
    wait(record.piece(&[1, 2, 3, 4]));
    assert_eq!(wait(ending.outcome()), TRY_AGAIN);
    assert!(!next(&got).ended);
}

#[test]
fn more_bytes_than_announced_before_the_call_lose_the_record_too() {
    let work = Arc::new(Work::default());
    let (take, got) = reads();
    let (mut record, mut ending) = first(work.begin(&take, &deliver([2, 2, 0, 1]), false));
    wait(record.piece(&[1]));
    wait(record.piece(&[1, 2, 2, 4, 4]));
    // The place is free at once, although `record` is still there.
    assert_eq!(now(ending.outcome()), Some(TRY_AGAIN));
    wait(record.piece(&[1]));
    drop(take);
    assert!(got.recv().is_err(), "the store was called");
}

/// T17b3 keeps these in a task that may move between threads.
#[test]
fn the_futures_can_move_between_threads() {
    fn moves<T: Send>(_: &T) {}
    let work = Arc::new(Work::default());
    let (mut record, mut ending) = first(work.begin(&reads().0, &deliver([1, 0, 0, 0]), false));
    moves(&record.piece(&[1]));
    moves(&ending.outcome());
}
