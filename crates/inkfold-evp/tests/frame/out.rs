//! The frames of outgoing mail: test 1 of SCR-005, and what else its section 3 refuses.

use inkfold_evp::{
    EdgeToVault, FrameError, LARGEST_SUBMISSION, OutCode, OutDone, OutStatus, OutStore, Submit,
    SubmitPiece, VaultToEdge,
};

use crate::bytes::{edge_frame, vault_frame};
use crate::{A, ACCOUNT, D, OUT_STATUS, SUBMIT, framed, from_edge, from_vault};

/// The key id and the store of the example: `40` to `5f`, and `e0` to `ef`.
const K: [u8; 32] = [
    0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
    0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f,
];
const S: [u8; 16] = [
    0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xeb, 0xec, 0xed, 0xee, 0xef,
];
/// `u64::MAX`.
const MOST: [u8; 10] = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1];
const DONE: VaultToEdge = VaultToEdge::OutDone(OutDone {
    submission_id: D,
    account: ACCOUNT,
});

fn store(accepted: u64) -> EdgeToVault<'static> {
    EdgeToVault::OutStore(OutStore { store: S, accepted })
}

fn status(code: OutCode) -> EdgeToVault<'static> {
    EdgeToVault::OutStatus(OutStatus {
        submission_id: D,
        account: ACCOUNT,
        code,
    })
}

fn submit(size: u32, ask: u64) -> VaultToEdge<'static> {
    VaultToEdge::Submit(Submit {
        submission_id: D,
        account: ACCOUNT,
        key_id: K,
        size,
        ask,
    })
}

fn piece(bytes: &[u8]) -> VaultToEdge<'_> {
    VaultToEdge::SubmitPiece(SubmitPiece { bytes })
}

/// In the order of the request.
#[test]
fn the_ten_frames_of_the_example() {
    let blob = vec![0xcc; 70_000];
    let (first, second) = blob.split_at(65_536);
    edge_frame(&store(300), [0, 0, 0, 0x13, 0x09], &[&S, &[0xac, 0x02]]);
    let size = &[0xf0, 0xa2, 0x04];
    let example = submit(70_000, 1);
    vault_frame(&example, [0, 0, 0, 0x45, 0x87], &[&D, &A, &K, size, &[1]]);
    let edge = |code, len, end: &[u8]| {
        edge_frame(&status(code), [0, 0, 0, len, 0x03], &[&D, &A, end]);
    };
    edge(OutCode::Send(1), 0x23, &[0x01, 0x01]);
    let count = &[0x80, 0x80, 0x04];
    vault_frame(&piece(first), [0, 1, 0, 0x04, 0x89], &[count, first]);
    let count = &[0xf0, 0x22];
    vault_frame(&piece(second), [0, 0, 0x11, 0x73, 0x89], &[count, second]);
    edge(OutCode::Accepted(301), 0x24, &[0x04, 0xad, 0x02]);
    edge(OutCode::Delivered, 0x23, &[0x05, 0x00]);
    vault_frame(&DONE, [0, 0, 0, 0x21, 0x8b], &[&D, &A]);
    vault_frame(&VaultToEdge::SubmitStop, [0, 0, 0, 0x01, 0x8a], &[]);
    edge(OutCode::Later(600), 0x24, &[0x02, 0xd8, 0x04]);
}

/// Those that the example does not have. One below and one above are in `refused.rs`.
#[test]
fn the_smallest_and_the_largest_of_each_frame() {
    edge_frame(&store(0), [0, 0, 0, 18, 0x09], &[&S, &[0]]);
    edge_frame(&store(u64::MAX), [0, 0, 0, 27, 0x09], &[&S, &MOST]);
    let latest = status(OutCode::NotYet(u64::MAX));
    edge_frame(&latest, [0, 0, 0, 44, 0x03], &[&D, &A, &[3], &MOST]);
    let smallest = submit(1, 1);
    vault_frame(&smallest, [0, 0, 0, 67, 0x87], &[&D, &A, &K, &[1], &[1]]);
    assert_eq!(LARGEST_SUBMISSION, 75_497_472);
    let size = &[0x80, 0x80, 0x80, 0x24];
    let largest = submit(75_497_472, u64::MAX);
    vault_frame(&largest, [0, 0, 0, 79, 0x87], &[&D, &A, &K, size, &MOST]);
    vault_frame(&piece(&[0xcc]), [0, 0, 0, 3, 0x89], &[&[1, 0xcc]]);
}

#[test]
fn each_code_has_its_number() {
    let named = [
        (1, 1, OutCode::Send(1)),
        (2, 0, OutCode::Later(0)),
        (3, 0, OutCode::NotYet(0)),
        (4, 0, OutCode::Accepted(0)),
        (5, 0, OutCode::Delivered),
        (6, 0, OutCode::Undelivered),
        (7, 0, OutCode::KeyExpired),
        (8, 0, OutCode::Lost),
    ];
    let refused = (16..=31).map(|number| (number, 0, OutCode::Refused(number)));
    for (number, value, code) in named.into_iter().chain(refused) {
        edge_frame(
            &status(code),
            [0, 0, 0, 35, 0x03],
            &[&D, &A, &[number, value]],
        );
    }
}

fn bad_status(code: u8, value: &[u8]) {
    let refused = from_edge(&framed(OUT_STATUS, &[&D, &A, &[code], value])).err();
    assert_eq!(refused, Some(FrameError::Body), "{code} {value:02x?}");
}

#[test]
fn every_other_code_is_a_broken_frame() {
    for code in (0..=u8::MAX).filter(|code| !matches!(code, 1..=8 | 16..=31)) {
        bad_status(code, &[0]);
        bad_status(code, &[1]);
    }
}

#[test]
fn a_value_where_0_is_due_is_a_broken_frame() {
    for code in (5..=8).chain(16..=31) {
        bad_status(code, &[1]);
        bad_status(code, &MOST);
    }
}

#[test]
fn a_number_longer_than_needed_is_a_broken_frame() {
    bad_status(1, &[0x81, 0]);
    bad_status(4, &[0xad, 0x82, 0]);
    let long_size = framed(SUBMIT, &[&D, &A, &K, &[0x81, 0], &[1]]);
    assert_eq!(from_vault(&long_size).err(), Some(FrameError::Body));
    let long_ask = framed(SUBMIT, &[&D, &A, &K, &[1], &[0x81, 0]]);
    assert_eq!(from_vault(&long_ask).err(), Some(FrameError::Body));
}

#[test]
fn a_size_of_0_or_above_the_largest_is_a_broken_frame() {
    // 0, one more than the most, and the most that four bytes hold.
    for size in [
        &[0][..],
        &[0x81, 0x80, 0x80, 0x24],
        &[0xff, 0xff, 0xff, 0x7f],
    ] {
        let refused = from_vault(&framed(SUBMIT, &[&D, &A, &K, size, &[1]])).err();
        assert_eq!(refused, Some(FrameError::Body), "{size:02x?}");
    }
}

#[test]
fn an_ask_of_0_is_a_broken_frame() {
    let read = from_vault(&framed(SUBMIT, &[&D, &A, &K, &[1], &[0]])).err();
    assert_eq!(read, Some(FrameError::Body));
    let mut out = vec![1, 2, 3];
    assert_eq!(submit(1, 0).write(&mut out), Err(FrameError::Body));
    assert_eq!(out, [1, 2, 3]);
}

#[test]
fn a_send_with_the_value_0_is_a_broken_frame() {
    bad_status(1, &[0]);
    let mut out = vec![1, 2, 3];
    let written = status(OutCode::Send(0)).write(&mut out);
    assert_eq!(written, Err(FrameError::Body));
    assert_eq!(out, [1, 2, 3]);
}

/// What the other side would refuse is not written, and nothing is appended.
#[test]
fn a_broken_frame_is_not_written() {
    let mut out = vec![1, 2, 3];
    for number in (0..=u8::MAX).filter(|number| !(16..=31).contains(number)) {
        let refused = status(OutCode::Refused(number)).write(&mut out);
        assert_eq!(refused, Err(FrameError::Body), "{number}");
    }
    for size in [0, 75_497_473, u32::MAX] {
        let refused = submit(size, 1).write(&mut out);
        assert_eq!(refused, Err(FrameError::Body), "{size}");
    }
    for bytes in [&[][..], &vec![0xcc; 65_537]] {
        assert_eq!(piece(bytes).write(&mut out), Err(FrameError::Length));
    }
    assert_eq!(out, [1, 2, 3]);
}

/// Whole and right, but for the side that sends them.
#[test]
fn a_frame_in_the_wrong_direction_is_refused() {
    let mut bytes = Vec::new();
    for frame in [store(300), status(OutCode::Send(1))] {
        bytes.clear();
        assert_eq!(frame.write(&mut bytes), Ok(()));
        assert_eq!(from_vault(&bytes).err(), Some(FrameError::WrongDirection));
    }
    for frame in [submit(1, 1), piece(&[0xcc]), VaultToEdge::SubmitStop, DONE] {
        bytes.clear();
        assert_eq!(frame.write(&mut bytes), Ok(()));
        assert_eq!(from_edge(&bytes).err(), Some(FrameError::WrongDirection));
    }
}
