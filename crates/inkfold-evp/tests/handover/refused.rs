//! What a reader refuses, and how early: SCR-051, "The tests, and what T15e delivers", test 8.

use core::fmt::Debug;

use inkfold_evp::{
    Budget, EdgeSig, FrameError, Piece, Record, SessionToSpool, SpoolRefusal, SpoolToSession,
};

use crate::{
    A, COMMIT, D, EDGE_SIG, PIECE, RECORD, REFUSED, STORED, framed, from_session, from_spool,
    header,
};

/// Each type with the smallest and the largest `len` of SCR-051, section 10.
const SENT: [(u8, usize, usize); 4] = [
    (RECORD, 39, 65_479),
    (PIECE, 3, 65_540),
    (EDGE_SIG, 65, 65),
    (COMMIT, 1, 1),
];
const ANSWERS: [(u8, usize, usize); 2] = [(STORED, 1, 1), (REFUSED, 2, 2)];

fn sent_error(input: &[u8]) -> Option<FrameError> {
    from_session(input).err()
}

fn answer_error(input: &[u8]) -> Option<FrameError> {
    from_spool(input).err()
}

/// Each reader has its own largest `len`: 65,540 and 2.
#[test]
fn inv_5_a_length_above_the_largest_of_the_reader_is_refused_at_four_bytes() {
    let check = |error: fn(&[u8]) -> Option<FrameError>, largest, little_endian| {
        for len in [0, largest + 1, little_endian, 0xffff_ffff] {
            let len = &header(len, 0)[..4];
            assert_eq!(error(len), Some(FrameError::Length), "{len:?}");
            assert_eq!(error(&len[..3]), None, "{len:?}");
        }
        assert_eq!(error(&header(largest, 0)[..4]), None);
    };
    // The 47 of the `Record` and the 1 of the `Stored` in the example, written little-endian.
    check(sent_error, 65_540, 0x2f00_0000);
    check(answer_error, 2, 0x0100_0000);
}

/// Only the five bytes of the header are given: a refusal cannot have waited for the body.
#[test]
fn inv_5_a_length_outside_the_limits_of_its_type_is_refused_at_five_bytes() {
    let check = |read: fn(&[u8]) -> Result<bool, FrameError>, kind, smallest, largest| {
        for len in [0, smallest - 1, largest + 1, 0xffff_ffff] {
            let refused = read(&header(len, kind));
            assert_eq!(refused, Err(FrameError::Length), "{kind:#x} {len}");
        }
        for len in [smallest, largest] {
            // A frame without a body is whole here; of the others more is needed.
            assert_eq!(read(&header(len, kind)), Ok(len == 1), "{kind:#x} {len}");
        }
    };
    for (kind, smallest, largest) in SENT {
        let read = |input: &[u8]| from_session(input).map(|frame| frame.is_some());
        check(read, kind, smallest, largest);
    }
    for (kind, smallest, largest) in ANSWERS {
        let read = |input: &[u8]| from_spool(input).map(|frame| frame.is_some());
        check(read, kind, smallest, largest);
    }
}

/// The numbers of `edge-keyd`, its reserved ones and every EVP number are among the unknown ones. With a
/// `len` of 1 a `Commit` and a `Stored` would be whole; 2 fits a `Refused` only, which then waits for its code.
#[test]
fn each_of_the_256_types_is_known_in_one_direction_at_most() {
    for kind in 0..=u8::MAX {
        let expected = match kind {
            0x21..=0x24 => (Some(FrameError::Length), Some(FrameError::WrongDirection)),
            0xa1 => (Some(FrameError::WrongDirection), Some(FrameError::Length)),
            0xaf => (Some(FrameError::WrongDirection), None),
            _ => (Some(FrameError::UnknownType), Some(FrameError::UnknownType)),
        };
        let input = header(2, kind);
        assert_eq!(sent_error(&input[..4]), None);
        assert_eq!(answer_error(&input[..4]), None);
        let found = (sent_error(&input), answer_error(&input));
        assert_eq!(found, expected, "{kind:#04x}");
    }
}

fn bad_sent_body(kind: u8, body: &[&[u8]]) {
    let input = framed(kind, body);
    let start = &input[..input.len().min(60)];
    assert_eq!(sent_error(&input), Some(FrameError::Body), "{start:02x?}");
}

fn bad_answer_body(kind: u8, body: &[&[u8]]) {
    let input = framed(kind, body);
    assert_eq!(answer_error(&input), Some(FrameError::Body), "{input:02x?}");
}

#[test]
fn a_byte_left_over_is_refused() {
    bad_sent_body(RECORD, &[&D, &A, &[0, 0, 3, 4, 5, 2, 0]]);
    bad_sent_body(PIECE, &[&[1, 0xaa, 0]]);
    // An empty piece is too short a frame, or has a byte left over.
    bad_sent_body(PIECE, &[&[0, 0]]);
    // These have one length only.
    for (kind, body) in [(EDGE_SIG, 65), (COMMIT, 1)] {
        let long = framed(kind, &[&vec![0x55; body]]);
        assert_eq!(sent_error(&long), Some(FrameError::Length), "{kind:#x}");
    }
    for (kind, body) in [(STORED, 1), (REFUSED, 2)] {
        let long = framed(kind, &[&vec![1; body]]);
        assert_eq!(answer_error(&long), Some(FrameError::Length), "{kind:#x}");
    }
}

#[test]
fn a_body_that_is_cut_is_refused() {
    bad_sent_body(RECORD, &[&D, &A, &[1, 0xc1, 0, 3, 4, 5]]);
    bad_sent_body(RECORD, &[&D, &A, &[7, 0xc1, 0, 3, 4, 5, 2]]);
    bad_sent_body(PIECE, &[&[2, 0xaa]]);
}

#[test]
fn a_number_longer_than_needed_is_refused() {
    // The length of `routing`, `seal_epoch`, and each of the four lengths.
    for place in 0..6 {
        let mut numbers = [0; 6].map(|number| vec![number]);
        numbers[place] = vec![0x80, 0];
        bad_sent_body(RECORD, &[&D, &A, &numbers.concat()]);
    }
    bad_sent_body(PIECE, &[&[0x81, 0, 0xaa]]);
}

/// With short numbers behind it, `len` is inside the limits: 65,460 and 65,479.
#[test]
fn inv_5_a_routing_above_65418_bytes_is_refused_where_len_allows_it() {
    let record = |length: [u8; 3], count| {
        let routing = vec![0xcc; count];
        framed(RECORD, &[&D, &A, &length, &routing, &[0, 3, 4, 5, 2]])
    };
    assert!(from_session(&record([0x8a, 0xff, 3], 65_418)).is_ok_and(|frame| frame.is_some()));
    let one_more = record([0x8b, 0xff, 3], 65_419);
    assert_eq!(one_more[..5], header(65_460, RECORD));
    assert_eq!(sent_error(&one_more), Some(FrameError::Body));
    let as_many_as_fit = record([0x9e, 0xff, 3], 65_438);
    assert_eq!(as_many_as_fit[..5], header(65_479, RECORD));
    assert_eq!(sent_error(&as_many_as_fit), Some(FrameError::Body));
}

#[test]
fn a_code_that_is_not_in_the_table_is_refused() {
    for code in [0, 5, 255] {
        bad_answer_body(REFUSED, &[&[code]]);
    }
}

/// Whether there is a frame or an error with this budget, and what is left of it.
fn sent_with(bytes: usize, input: &[u8]) -> (Result<bool, FrameError>, usize) {
    let mut budget = Budget::new(bytes);
    let read = SessionToSpool::read(input, &mut budget).map(|frame| frame.is_some());
    (read, budget.remaining())
}

fn answer_with(bytes: usize, input: &[u8]) -> (Result<bool, FrameError>, usize) {
    let mut budget = Budget::new(bytes);
    let read = SpoolToSession::read(input, &mut budget).map(|frame| frame.is_some());
    (read, budget.remaining())
}

#[test]
fn inv_5_65544_and_6_bytes_are_enough_and_one_less_is_refused_before_the_body() {
    let piece = framed(PIECE, &[&[0x80, 0x80, 4], &vec![0x55; 65_536]]);
    assert_eq!(sent_with(65_544, &piece), (Ok(true), 0));
    assert_eq!(sent_with(65_544, &piece[..5]), (Ok(false), 65_544));
    assert_eq!(
        sent_with(65_543, &piece[..5]).0,
        Err(FrameError::OverBudget)
    );
    let refused = framed(REFUSED, &[&[1]]);
    assert_eq!(answer_with(6, &refused), (Ok(true), 0));
    assert_eq!(answer_with(6, &refused[..5]), (Ok(false), 6));
    assert_eq!(answer_with(5, &refused[..5]).0, Err(FrameError::OverBudget));
    assert_eq!(SessionToSpool::LARGEST_FRAME, 65_544);
    assert_eq!(SpoolToSession::LARGEST_FRAME, 6);
}

#[test]
fn inv_5_an_unfinished_frame_costs_nothing() {
    let sent = [
        framed(
            RECORD,
            &[&D, &A, &[2, 0xc1, 0xc2, 0x84, 0x86, 0x88, 8, 3, 4, 5, 2]],
        ),
        framed(PIECE, &[&[2, 0xaa, 0xbb]]),
        framed(EDGE_SIG, &[&[0x55; 64]]),
        framed(COMMIT, &[]),
    ];
    for frame in sent {
        for end in 0..frame.len() {
            assert_eq!(sent_with(100, &frame[..end]), (Ok(false), 100), "{end}");
        }
        assert_eq!(sent_with(100, &frame), (Ok(true), 100 - frame.len()));
    }
    for frame in [framed(STORED, &[]), framed(REFUSED, &[&[2]])] {
        for end in 0..frame.len() {
            assert_eq!(answer_with(6, &frame[..end]), (Ok(false), 6), "{end}");
        }
        assert_eq!(answer_with(6, &frame), (Ok(true), 6 - frame.len()));
    }
}

/// Compiles only for a type without a `Debug`: with one, both implementations fit and `_` has no one answer.
trait NoDebug<Marker> {
    fn has_none() {}
}
struct WithDebug;
impl<T> NoDebug<()> for T {}
impl<T: Debug> NoDebug<WithDebug> for T {}

/// INV-7: a frame cannot reach a log by accident.
#[test]
fn inv_7_no_frame_has_a_debug_and_an_error_shows_nothing_of_one() {
    <SessionToSpool as NoDebug<_>>::has_none();
    <Record as NoDebug<_>>::has_none();
    <Piece as NoDebug<_>>::has_none();
    <EdgeSig as NoDebug<_>>::has_none();
    <SpoolToSession as NoDebug<_>>::has_none();
    <SpoolRefusal as NoDebug<_>>::has_none();

    let error = answer_error(&framed(REFUSED, &[&[5]])).unwrap();
    assert_eq!(format!("{error:?}"), "Body");
}
