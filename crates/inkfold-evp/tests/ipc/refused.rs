//! What a reader refuses, and how early: SCR-051, "The tests, and what T15e delivers", tests 2 to 5.

use core::fmt::Debug;

use inkfold_evp::{
    Budget, EdgeToVault, FrameError, KeydToSession, Refusal, SealSignature, SessionToKeyd,
    SignSeal, SignTls, TlsSignature, VaultToEdge,
};

use crate::{
    H, REFUSED, SEAL_SIGNATURE, SIGN_SEAL, SIGN_TLS, TLS_SIGNATURE, framed, from_keyd,
    from_session, header,
};

/// Each type with the smallest and the largest `len` of SCR-051, section 7.
const REQUESTS: [(u8, usize, usize); 2] = [(SIGN_TLS, 35, 53), (SIGN_SEAL, 34, 38)];
const ANSWERS: [(u8, usize, usize); 3] = [
    (TLS_SIGNATURE, 3, 515),
    (SEAL_SIGNATURE, 65, 65),
    (REFUSED, 2, 2),
];

fn request_error(input: &[u8]) -> Option<FrameError> {
    from_session(input).err()
}

fn answer_error(input: &[u8]) -> Option<FrameError> {
    from_keyd(input).err()
}

/// Each reader has its own largest `len`: 53 and 515.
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
    // The 36 of the `SignTls` and the 65 of the `SealSignature` in the example, written little-endian.
    check(request_error, 53, 0x2400_0000);
    check(answer_error, 515, 0x4100_0000);
}

/// Only the five bytes of the header are given: a refusal cannot have waited for the body.
#[test]
fn inv_5_a_length_outside_the_limits_of_its_type_is_refused_at_five_bytes() {
    let check = |error: fn(&[u8]) -> Option<FrameError>, kind, smallest, largest| {
        for len in [0, smallest - 1, largest + 1, 0xffff_ffff] {
            let refused = error(&header(len, kind));
            assert_eq!(refused, Some(FrameError::Length), "{kind:#x} {len}");
        }
        for len in [smallest, largest] {
            assert_eq!(error(&header(len, kind)), None, "{kind:#x} {len}");
        }
    };
    for (kind, smallest, largest) in REQUESTS {
        check(request_error, kind, smallest, largest);
    }
    for (kind, smallest, largest) in ANSWERS {
        check(answer_error, kind, smallest, largest);
    }
}

/// `0x00`, `0x80`, the reserved numbers, those of `edge-spool` and every EVP number are among the unknown
/// ones. A type is refused before the limits of its length are looked at: a `len` of 1 fits none of the five.
#[test]
fn each_of_the_256_types_is_known_in_one_direction_at_most() {
    for kind in 0..=u8::MAX {
        let expected = match kind {
            0x11 | 0x12 => (FrameError::Length, FrameError::WrongDirection),
            0x91 | 0x92 | 0x9f => (FrameError::WrongDirection, FrameError::Length),
            _ => (FrameError::UnknownType, FrameError::UnknownType),
        };
        let input = header(1, kind);
        assert_eq!(request_error(&input[..4]), None);
        assert_eq!(answer_error(&input[..4]), None);
        let found = (request_error(&input), answer_error(&input));
        assert_eq!(found, (Some(expected.0), Some(expected.1)), "{kind:#04x}");
    }
}

/// And the link to the vault knows none of the five.
#[test]
fn the_link_to_the_vault_does_not_know_these_types() {
    for (kind, len, _) in REQUESTS.into_iter().chain(ANSWERS) {
        let input = header(len, kind);
        let edge = EdgeToVault::read(&input, &mut Budget::new(1000)).err();
        let vault = VaultToEdge::read(&input, &mut Budget::new(1000)).err();
        assert_eq!(edge, Some(FrameError::UnknownType), "{kind:#04x}");
        assert_eq!(vault, Some(FrameError::UnknownType), "{kind:#04x}");
    }
}

fn bad_request_body(kind: u8, body: &[&[u8]]) {
    let input = framed(kind, body);
    assert_eq!(
        request_error(&input),
        Some(FrameError::Body),
        "{input:02x?}"
    );
}

fn bad_answer_body(kind: u8, body: &[&[u8]]) {
    let input = framed(kind, body);
    assert_eq!(answer_error(&input), Some(FrameError::Body), "{input:02x?}");
}

#[test]
fn a_byte_left_over_is_refused() {
    bad_request_body(SIGN_TLS, &[&[0x83, 8, 0x20], &H, &[0]]);
    bad_request_body(SIGN_SEAL, &[&[0], &H, &[0]]);
    bad_answer_body(TLS_SIGNATURE, &[&[1, 0xaa, 0]]);
    // An empty signature is too short a frame, or has a byte left over.
    bad_answer_body(TLS_SIGNATURE, &[&[0, 0]]);
    // These two have one length only.
    let seal = framed(SEAL_SIGNATURE, &[&[0x55; 65]]);
    assert_eq!(answer_error(&seal), Some(FrameError::Length));
    let refused = framed(REFUSED, &[&[2, 0]]);
    assert_eq!(answer_error(&refused), Some(FrameError::Length));
}

#[test]
fn a_body_that_is_cut_is_refused() {
    bad_request_body(SIGN_TLS, &[&[0x83, 8, 0x21], &H]);
    bad_request_body(SIGN_SEAL, &[&[0xff, 0xff, 0xff, 0xff, 0x0f], &H[..31]]);
    bad_answer_body(TLS_SIGNATURE, &[&[2, 0xaa]]);
}

#[test]
fn a_number_longer_than_needed_is_refused() {
    bad_request_body(SIGN_TLS, &[&[0x80, 0, 0x20], &H]);
    bad_request_body(SIGN_TLS, &[&[0, 0xa0, 0], &H]);
    bad_request_body(SIGN_SEAL, &[&[0x80, 0], &H]);
    bad_answer_body(TLS_SIGNATURE, &[&[0x81, 0, 0xaa]]);
}

/// With a `scheme` of one byte the `len`, 52 and 53, is inside the limits.
#[test]
fn inv_5_a_hash_above_48_bytes_is_refused_where_len_allows_it() {
    bad_request_body(SIGN_TLS, &[&[0, 49], &[0xcc; 49]]);
    bad_request_body(SIGN_TLS, &[&[0, 50], &[0xcc; 50]]);
}

#[test]
fn a_code_that_is_not_in_the_table_is_refused() {
    for code in [0, 5, 255] {
        bad_answer_body(REFUSED, &[&[code]]);
    }
}

/// Whether there is a frame or an error with this budget, and what is left of it.
fn request_with(bytes: usize, input: &[u8]) -> (Result<bool, FrameError>, usize) {
    let mut budget = Budget::new(bytes);
    let read = SessionToKeyd::read(input, &mut budget).map(|frame| frame.is_some());
    (read, budget.remaining())
}

fn answer_with(bytes: usize, input: &[u8]) -> (Result<bool, FrameError>, usize) {
    let mut budget = Budget::new(bytes);
    let read = KeydToSession::read(input, &mut budget).map(|frame| frame.is_some());
    (read, budget.remaining())
}

#[test]
fn inv_5_57_and_519_bytes_are_enough_and_one_less_is_refused_before_the_body() {
    let request = framed(SIGN_TLS, &[&[0xff, 0xff, 3, 0x30], &[0xcc; 48]]);
    assert_eq!(request_with(57, &request), (Ok(true), 0));
    assert_eq!(request_with(57, &request[..5]), (Ok(false), 57));
    assert_eq!(
        request_with(56, &request[..5]).0,
        Err(FrameError::OverBudget)
    );
    let answer = framed(TLS_SIGNATURE, &[&[0x80, 4], &[0x55; 512]]);
    assert_eq!(answer_with(519, &answer), (Ok(true), 0));
    assert_eq!(answer_with(519, &answer[..5]), (Ok(false), 519));
    assert_eq!(
        answer_with(518, &answer[..5]).0,
        Err(FrameError::OverBudget)
    );
    assert_eq!(SessionToKeyd::LARGEST_FRAME, 57);
    assert_eq!(KeydToSession::LARGEST_FRAME, 519);
}

#[test]
fn inv_5_an_unfinished_frame_costs_nothing() {
    let requests = [
        framed(SIGN_TLS, &[&[0x83, 8, 0x20], &H]),
        framed(SIGN_SEAL, &[&[0x84, 0x86, 0x88, 8], &H]),
    ];
    for frame in requests {
        for end in 0..frame.len() {
            assert_eq!(request_with(57, &frame[..end]), (Ok(false), 57), "{end}");
        }
        assert_eq!(request_with(57, &frame), (Ok(true), 57 - frame.len()));
    }
    let answers = [
        framed(TLS_SIGNATURE, &[&[1, 0xaa]]),
        framed(SEAL_SIGNATURE, &[&[0x55; 64]]),
        framed(REFUSED, &[&[2]]),
    ];
    for frame in answers {
        for end in 0..frame.len() {
            assert_eq!(answer_with(519, &frame[..end]), (Ok(false), 519), "{end}");
        }
        assert_eq!(answer_with(519, &frame), (Ok(true), 519 - frame.len()));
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
    <SessionToKeyd as NoDebug<_>>::has_none();
    <SignTls as NoDebug<_>>::has_none();
    <SignSeal as NoDebug<_>>::has_none();
    <KeydToSession as NoDebug<_>>::has_none();
    <TlsSignature as NoDebug<_>>::has_none();
    <SealSignature as NoDebug<_>>::has_none();
    <Refusal as NoDebug<_>>::has_none();

    let error = answer_error(&framed(REFUSED, &[&[5]])).unwrap();
    assert_eq!(format!("{error:?}"), "Body");
}
