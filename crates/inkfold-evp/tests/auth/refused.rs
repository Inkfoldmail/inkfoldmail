//! What a reader refuses, and how early: SCR-064, tests 2, 3 and 3a.

use core::fmt::Debug;

use inkfold_evp::{
    Access, AccessQuestion, AddDevice, AuthRefusal, AuthToCore, Budget, CoreToAuth, Device,
    EdgeToVault, Enrol, FrameError, KeydToOut, KeydToSession, LoginFinish, LoginStart, OutToKeyd,
    Pair, PasswordFinish, PasswordStart, Recover, Recovery, RefreshQuestion, RegisterStart,
    SessionToKeyd, SessionToSpool, SpoolToSession, VaultToEdge, Wait,
};

use crate::{
    ACCOUNT, ANSWERS, DEVICE, LAST_BYTES, NOW_BYTES, QUESTIONS, TEXT_1, TEXT_2, TOKEN, framed,
    from_auth, from_core, header,
};

fn question_error(input: &[u8]) -> Option<FrameError> {
    from_core(input).err()
}

fn answer_error(input: &[u8]) -> Option<FrameError> {
    from_auth(input).err()
}

/// Each reader has its own largest `len`: 289 and 321.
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
    // The 54 of the `Refresh` and the 91 of the `Pair` in the examples, written little-endian.
    check(question_error, 289, 0x3600_0000);
    check(answer_error, 321, 0x5b00_0000);
}

/// Only the five bytes of the header are given: a refusal cannot have waited for the body.
#[test]
fn inv_5_a_length_outside_the_limits_of_its_type_is_refused_at_five_bytes() {
    let check = |error: fn(&[u8]) -> Option<FrameError>, kind, smallest, largest| {
        for len in [0, smallest - 1, largest + 1, 0xffff_ffff] {
            let refused = error(&header(len, kind));
            assert_eq!(refused, Some(FrameError::Length), "{kind:#x} {len}");
        }
        if largest > 1 {
            for len in [smallest, largest] {
                assert_eq!(error(&header(len, kind)), None, "{kind:#x} {len}");
            }
        }
    };
    for (kind, smallest, largest) in QUESTIONS {
        check(question_error, kind, smallest, largest);
    }
    for (kind, smallest, largest) in ANSWERS {
        check(answer_error, kind, smallest, largest);
    }
}

/// The reserved numbers and those of every other pair are among the unknown ones. A type is refused before the
/// limits of its length are looked at.
#[test]
fn each_of_the_256_types_is_known_in_one_direction_at_most() {
    for kind in 0..=u8::MAX {
        // Within the reader's largest, and outside the limits of all 24.
        let input = header(4, kind);
        let expected = match kind {
            0x31..=0x3f => (FrameError::Length, FrameError::WrongDirection),
            0xb1..=0xb7 | 0xbe | 0xbf => (FrameError::WrongDirection, FrameError::Length),
            _ => (FrameError::UnknownType, FrameError::UnknownType),
        };
        assert_eq!(question_error(&input[..4]), None);
        assert_eq!(answer_error(&input[..4]), None);
        let found = (question_error(&input), answer_error(&input));
        assert_eq!(found, (Some(expected.0), Some(expected.1)), "{kind:#04x}");
    }
}

#[test]
fn no_other_pair_knows_these_types() {
    for (kind, ..) in QUESTIONS.into_iter().chain(ANSWERS) {
        // Within the largest `len` of each reader.
        let input = &header(2, kind);
        let budget = &mut Budget::new(1000);
        let errors = [
            EdgeToVault::read(input, budget).err(),
            VaultToEdge::read(input, budget).err(),
            SessionToKeyd::read(input, budget).err(),
            KeydToSession::read(input, budget).err(),
            OutToKeyd::read(input, budget).err(),
            KeydToOut::read(input, budget).err(),
            SessionToSpool::read(input, budget).err(),
            SpoolToSession::read(input, budget).err(),
        ];
        assert_eq!(errors, [Some(FrameError::UnknownType); 8], "{kind:#04x}");
    }
}

fn bad_question(kind: u8, body: &[&[u8]]) {
    let input = framed(kind, body);
    let refused = Some(FrameError::Body);
    assert_eq!(question_error(&input), refused, "{input:02x?}");
}

fn bad_answer(kind: u8, body: &[&[u8]]) {
    let input = framed(kind, body);
    let refused = Some(FrameError::Body);
    assert_eq!(answer_error(&input), refused, "{input:02x?}");
}

/// What follows `now` in the eight questions that have one.
fn after_now() -> [(u8, Vec<u8>); 8] {
    [
        (0x31, TOKEN.to_vec()),
        (0x33, [&DEVICE[..], &TOKEN].concat()),
        (0x34, TOKEN.to_vec()),
        (0x35, [&DEVICE[..], &TOKEN].concat()),
        (0x36, TOKEN.to_vec()),
        (0x38, [&DEVICE[..], &[1; 64]].concat()),
        (0x39, [TOKEN, [1; 32]].concat()),
        (0x3a, [&TOKEN[..], &[1; 192]].concat()),
    ]
}

#[test]
fn a_longer_form_of_now_a_byte_left_over_and_a_cut_body_are_refused() {
    for (kind, rest) in after_now() {
        bad_question(kind, &[&[0x80, 0], &rest]);
        bad_question(kind, &[&[0x80, 0xf0, 0xcb, 0xd9, 0x86, 0], &rest]);
        // More than 64 bits.
        let above = [&LAST_BYTES[..9], &[2]].concat();
        bad_question(kind, &[&above, &rest]);
        bad_question(kind, &[&[0], &rest, &[0]]);
        bad_question(kind, &[NOW_BYTES, &rest[1..]]);
    }
}

fn access(jkt: &[u8], rest: &[u8]) -> Vec<u8> {
    let [.., len] = jkt.len().to_be_bytes();
    [&ACCOUNT[..], &DEVICE, &[len], jkt, rest].concat()
}

/// That postcard refuses it is measured here; SCR-064 only recalled it.
#[test]
fn a_bool_is_00_or_01() {
    for byte in 2..=u8::MAX {
        bad_answer(0xb1, &[&access(&[0x78; 43], &[0, byte, 0])]);
        bad_answer(0xb1, &[&access(&[0x78; 43], &[0, 0, byte])]);
        // `first` of `RegisterStart`.
        bad_question(0x3b, &[&ACCOUNT, &[1; 32], &[byte]]);
    }
}

#[test]
fn a_longer_form_of_a_number_in_an_answer_is_refused() {
    let texts = [&[0x2b], &TEXT_1[..], &[0x2b], TEXT_2].concat();
    bad_answer(0xb1, &[&access(&[0x78; 43], &[0x80, 0, 0, 0])]);
    bad_answer(0xb4, &[&texts, &[0x81, 0]]);
    bad_answer(0xbe, &[&[0x81, 0]]);
    // The length of a text; the bytes still fit `len`.
    bad_answer(
        0xb1,
        &[&ACCOUNT, &DEVICE, &[0xab, 0], &[0x78; 43], &[0, 0, 0]],
    );
    let longer = [&[0xab, 0], &TEXT_1[..], &[0x2b], TEXT_2].concat();
    bad_answer(0xb4, &[&longer, &[1]]);
    // A byte left over.
    bad_answer(0xb1, &[&access(&[0x78; 43], &[0, 0, 0, 0])]);
    bad_answer(0xb4, &[&texts, &[1, 0]]);
    bad_answer(0xbe, &[&[1, 0]]);
}

/// Beside a longer number each of these fits `len`.
#[test]
fn inv_5_a_jkt_of_another_size_than_43_is_refused_where_len_allows_it() {
    for size in [42, 44] {
        bad_answer(0xb1, &[&access(&[0x78; 45][..size], &[0x84, 7, 0, 0])]);
    }
}

#[test]
fn inv_5_a_text_of_another_size_than_43_is_refused_where_len_allows_it() {
    let pair = |access: usize, refresh: usize, seconds: &[u8]| {
        let sizes = [access, refresh].map(|size| size.to_be_bytes()[7]);
        let text = [b'A'; 44];
        let first = [&[sizes[0]], &text[..access]].concat();
        let second = [&[sizes[1]], &text[..refresh]].concat();
        bad_answer(0xb4, &[&first, &second, seconds]);
    };
    pair(42, 44, &[1]);
    pair(44, 42, &[1]);
    pair(42, 44, &[0x84, 7]);
    pair(44, 42, &[0x84, 7]);
    pair(42, 43, &[0x84, 7]);
    pair(43, 42, &[0x84, 7]);
    pair(43, 44, &[1]);
    pair(44, 43, &[1]);
}

/// 0, 901 and 16,383.
#[test]
fn inv_5_seconds_outside_1_to_900_are_refused() {
    let texts = [&[0x2b], &TEXT_1[..], &[0x2b], TEXT_2].concat();
    for seconds in [&[0][..], &[0x85, 7], &[0xff, 0x7f]] {
        bad_answer(0xbe, &[seconds]);
        bad_answer(0xb4, &[&texts, seconds]);
    }
}

#[test]
fn a_code_that_is_not_in_the_table_is_refused() {
    for code in (0..=u8::MAX).filter(|code| !matches!(code, 1..=7 | 9)) {
        bad_answer(0xbf, &[&[code]]);
    }
}

/// Whether there is a frame or an error with this budget, and what is left of it.
fn question_with(bytes: usize, input: &[u8]) -> (Result<bool, FrameError>, usize) {
    let mut budget = Budget::new(bytes);
    let read = CoreToAuth::read(input, &mut budget).map(|frame| frame.is_some());
    (read, budget.remaining())
}

fn answer_with(bytes: usize, input: &[u8]) -> (Result<bool, FrameError>, usize) {
    let mut budget = Budget::new(bytes);
    let read = AuthToCore::read(input, &mut budget).map(|frame| frame.is_some());
    (read, budget.remaining())
}

/// The largest question of SCR-064 and the largest answer.
#[test]
fn inv_5_239_and_325_bytes_are_enough_and_one_less_is_refused_before_the_body() {
    let over = Err(FrameError::OverBudget);
    let question = framed(0x3a, &[LAST_BYTES, &TOKEN, &[1; 192]]);
    assert_eq!(question_with(239, &question), (Ok(true), 0));
    assert_eq!(question_with(239, &question[..238]), (Ok(false), 239));
    assert_eq!(question_with(238, &question[..5]).0, over);
    let answer = framed(0xb5, &[&[1; 320]]);
    assert_eq!(answer_with(325, &answer), (Ok(true), 0));
    assert_eq!(answer_with(325, &answer[..324]), (Ok(false), 325));
    assert_eq!(answer_with(324, &answer[..5]).0, over);
    assert_eq!(AuthToCore::LARGEST_FRAME, 325);
}

/// The two largest questions of all.
#[test]
fn inv_5_293_bytes_are_enough_for_any_question_and_one_less_is_refused_before_the_body() {
    for kind in [0x3c, 0x3f] {
        let question = framed(kind, &[&ACCOUNT, &DEVICE, &TOKEN, &[1; 224]]);
        assert_eq!(question_with(293, &question), (Ok(true), 0));
        assert_eq!(question_with(293, &question[..292]), (Ok(false), 293));
        let over = Err(FrameError::OverBudget);
        assert_eq!(question_with(292, &question[..5]).0, over);
    }
    assert_eq!(CoreToAuth::LARGEST_FRAME, 293);
}

/// Compiles only for a type without the trait: with it, both implementations fit and `_` has no one answer.
macro_rules! none_has {
    ($($bound:path),+; $($frame:ty),+) => {{
        trait Without<Marker> {
            fn it() {}
        }
        impl<T> Without<()> for T {}
        $({
            struct With;
            impl<T: $bound> Without<With> for T {}
        })+
        $(<$frame as Without<_>>::it();)+
    }};
}

/// INV-7, and SCR-064, decision 4. `Clone` stands for `Copy` too, which needs it.
#[test]
fn inv_7_no_frame_has_a_debug_and_no_secret_can_be_copied() {
    none_has!(Debug, Clone, PartialEq;
        CoreToAuth, AccessQuestion, RefreshQuestion, LoginStart, LoginFinish, PasswordStart, PasswordFinish,
        RegisterStart, Enrol, AddDevice, Recover, AuthToCore, Access, Device, Pair, Recovery, Wait
    );
    none_has!(Debug; AuthRefusal);

    let error = answer_error(&framed(0xbf, &[&[8]])).unwrap();
    assert_eq!(format!("{error:?}"), "Body");
}
