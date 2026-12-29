//! The frames of a connection of `edge-out` (SCR-057, decision 2). The largest counts and the budgets are written
//! out again here: 253, 65,536 and 1,880; 65,831 and 1,887.

use core::fmt::Debug;

use inkfold_evp::{
    Budget, DkimSignatures, EdgeToVault, FrameError, KeydToOut, KeydToSession, OutToKeyd, Refusal,
    SessionToKeyd, SignDkim, SignSeal, SignTls, VaultToEdge,
};
use proptest::collection::vec;
use proptest::prelude::*;

use crate::{Answer, H, REFUSED, SIGN_SEAL, SIGN_TLS, framed, from_session, header};

const SIGN_DKIM: u8 = 0x13;
const DKIM_SIGNATURES: u8 = 0x93;

fn from_out(input: &[u8]) -> Answer<OutToKeyd<'_>> {
    OutToKeyd::read(input, &mut Budget::new(65_831))
}

fn to_out(input: &[u8]) -> Answer<KeydToOut<'_>> {
    KeydToOut::read(input, &mut Budget::new(1_887))
}

fn sign_dkim<'a>(domain: &'a [u8], fields: &'a [u8]) -> OutToKeyd<'a> {
    OutToKeyd::SignDkim(SignDkim {
        domain,
        body_hash: H,
        fields,
    })
}

fn signatures(fields: &[u8]) -> KeydToOut<'_> {
    KeydToOut::DkimSignatures(DkimSignatures { fields })
}

fn request(frame: &OutToKeyd, bytes: &[u8]) {
    let mut written = Vec::new();
    assert_eq!(frame.write(&mut written), Ok(()));
    assert!(written == bytes);
    assert!(from_out(bytes) == Ok(Some((*frame, bytes.len()))));
}

fn answer(frame: &KeydToOut, bytes: &[u8]) {
    let mut written = Vec::new();
    assert_eq!(frame.write(&mut written), Ok(()));
    assert!(written == bytes);
    assert!(to_out(bytes) == Ok(Some((*frame, bytes.len()))));
}

#[test]
fn sign_dkim_is_a_domain_a_hash_and_the_fields() {
    request(
        &sign_dkim(b"a.b", b"from:x\r\n"),
        &[&[0, 0, 0, 46, 0x13, 3], &b"a.b"[..], &H, b"\x08from:x\r\n"].concat(),
    );
    // The smallest and the largest.
    request(
        &sign_dkim(b"a", b"b"),
        &[&[0, 0, 0, 37, 0x13, 1, b'a'], &H[..], &[1, b'b']].concat(),
    );
    request(
        &sign_dkim(&[0x61; 253], &vec![0x62; 65_536]),
        &[
            &[0, 1, 1, 0x23, 0x13, 0xfd, 1],
            &[0x61; 253][..],
            &H,
            &[0x80, 0x80, 4],
            &vec![0x62; 65_536],
        ]
        .concat(),
    );
}

#[test]
fn dkim_signatures_are_a_length_and_the_fields() {
    answer(&signatures(b"x"), &[0, 0, 0, 3, 0x93, 1, b'x']);
    answer(
        &signatures(&[0x55; 1_880]),
        &[&[0, 0, 7, 0x5b, 0x93, 0xd8, 0x0e], &[0x55; 1_880][..]].concat(),
    );
}

/// The same bytes as on a connection of `edge-smtpd`.
#[test]
fn edge_out_can_read_a_refusal_and_write_the_other_two_requests() {
    for (code, byte) in [
        (Refusal::NotAllowed, 1),
        (Refusal::OverLimit, 2),
        (Refusal::WrongValue, 3),
        (Refusal::Failed, 4),
    ] {
        answer(&KeydToOut::Refused(code), &[0, 0, 0, 2, 0x9f, byte]);
    }
    let tls = SignTls {
        scheme: 0x0403,
        transcript_hash: &H,
    };
    let bytes = framed(SIGN_TLS, &[&[0x83, 0x08, 0x20], &H]);
    request(&OutToKeyd::SignTls(tls), &bytes);
    let seal = SignSeal {
        seal_epoch: 5,
        digest: H,
    };
    request(&OutToKeyd::SignSeal(seal), &framed(SIGN_SEAL, &[&[5], &H]));
}

#[test]
fn inv_5_a_length_above_the_largest_of_the_reader_is_refused_at_four_bytes_for_edge_out() {
    let check = |error: fn(&[u8]) -> Option<FrameError>, largest| {
        for len in [0, largest + 1, 0xffff_ffff] {
            let len = &header(len, 0)[..4];
            assert_eq!(error(len), Some(FrameError::Length), "{len:?}");
            assert_eq!(error(&len[..3]), None, "{len:?}");
        }
        assert_eq!(error(&header(largest, 0)[..4]), None);
    };
    check(|input| from_out(input).err(), 65_827);
    check(|input| to_out(input).err(), 1_883);
}

#[test]
fn inv_5_a_length_outside_the_limits_of_its_type_is_refused_at_five_bytes_for_edge_out() {
    let check = |error: fn(&[u8]) -> Option<FrameError>, kind, smallest, largest| {
        for len in [0, smallest - 1, largest + 1] {
            let refused = error(&header(len, kind));
            assert_eq!(refused, Some(FrameError::Length), "{kind:#x} {len}");
        }
        for len in [smallest, largest] {
            assert_eq!(error(&header(len, kind)), None, "{kind:#x} {len}");
        }
    };
    let request = |input: &[u8]| from_out(input).err();
    check(request, SIGN_TLS, 35, 53);
    check(request, SIGN_SEAL, 34, 38);
    check(request, SIGN_DKIM, 37, 65_827);
    let answer = |input: &[u8]| to_out(input).err();
    check(answer, DKIM_SIGNATURES, 3, 1_883);
    check(answer, REFUSED, 2, 2);
}

/// A `len` of 1 fits none of them. The signatures for `edge-smtpd` are unknown here.
#[test]
fn each_of_the_256_types_is_known_in_one_direction_at_most_for_edge_out() {
    for kind in 0..=u8::MAX {
        let expected = match kind {
            0x11..=0x13 => (FrameError::Length, FrameError::WrongDirection),
            0x93 | 0x9f => (FrameError::WrongDirection, FrameError::Length),
            _ => (FrameError::UnknownType, FrameError::UnknownType),
        };
        let input = header(1, kind);
        let found = (from_out(&input).err(), to_out(&input).err());
        assert_eq!(found, (Some(expected.0), Some(expected.1)), "{kind:#04x}");
    }
}

#[test]
fn the_other_readers_do_not_know_the_two_new_types() {
    for kind in [SIGN_DKIM, DKIM_SIGNATURES] {
        let input = header(40, kind);
        let mut budget = Budget::new(1_000);
        let found = [
            from_session(&input).err(),
            KeydToSession::read(&input, &mut budget).err(),
            EdgeToVault::read(&input, &mut Budget::new(1_000)).err(),
            VaultToEdge::read(&input, &mut Budget::new(1_000)).err(),
        ];
        assert_eq!(found, [Some(FrameError::UnknownType); 4], "{kind:#04x}");
    }
    // And `edge-smtpd` cannot announce as much as `edge-out`.
    assert_eq!(SessionToKeyd::LARGEST_FRAME, 57);
    assert_eq!(
        from_session(&[0, 1, 1, 0x23]).err(),
        Some(FrameError::Length)
    );
}

fn bad_request_body(body: &[&[u8]]) {
    let input = framed(SIGN_DKIM, body);
    assert!(from_out(&input) == Err(FrameError::Body), "{}", input.len());
}

/// Each count is one that `len` allows.
#[test]
fn inv_5_a_count_outside_its_limits_is_refused_where_len_allows_it() {
    bad_request_body(&[&[0xfe, 1], &[0x61; 254], &H, &[1, 0x62]]);
    bad_request_body(&[&[1, 0x61], &H, &[0x81, 0x80, 4], &vec![0x62; 65_537]]);
    // The two frames with one empty field that the card writes out: `len` is 37 in both.
    let empty_domain = [&[0, 0, 0, 0x25, 0x13, 0], &H[..], &[2, 0x61, 0x62]].concat();
    let empty_fields = [&[0, 0, 0, 0x25, 0x13, 2, 0x61, 0x62], &H[..], &[0]].concat();
    for input in [empty_domain, empty_fields] {
        assert!(from_out(&input) == Err(FrameError::Body), "{input:02x?}");
    }
}

#[test]
fn a_body_with_another_form_is_refused_for_edge_out() {
    // A byte left over, a cut one, and a count that is longer than needed.
    bad_request_body(&[&[1, 0x61], &H, &[1, 0x62, 0]]);
    bad_request_body(&[&[1, 0x61], &H, &[3, 0x62, 0x62]]);
    bad_request_body(&[&[0x81, 0, 0x61], &H, &[1, 0x62]]);
    bad_request_body(&[&[1, 0x61], &H, &[0x81, 0, 0x62]]);
    for body in [&[1, 0x55, 0][..], &[0, 0], &[2, 0x55], &[0x81, 0, 0x55]] {
        let input = framed(DKIM_SIGNATURES, &[body]);
        assert_eq!(to_out(&input).err(), Some(FrameError::Body), "{body:?}");
    }
    let code = framed(REFUSED, &[&[5]]);
    assert_eq!(to_out(&code).err(), Some(FrameError::Body));
}

#[test]
fn inv_5_a_frame_outside_its_limits_is_not_written_for_edge_out() {
    let mut written = vec![1, 2, 3];
    let long = vec![0x61; 65_537];
    for (domain, fields) in [(0, 2), (2, 0), (254, 1), (1, 65_537)] {
        let refused = sign_dkim(&long[..domain], &long[..fields]).write(&mut written);
        assert_eq!(refused, Err(FrameError::Length), "{domain} {fields}");
    }
    for count in [0, 1_881] {
        let refused = signatures(&long[..count]).write(&mut written);
        assert_eq!(refused, Err(FrameError::Length), "{count}");
    }
    assert_eq!(written, [1, 2, 3]);
}

#[test]
fn inv_5_65831_and_1887_bytes_are_enough_and_one_less_is_refused_before_the_body() {
    assert_eq!(OutToKeyd::LARGEST_FRAME, 65_831);
    assert_eq!(KeydToOut::LARGEST_FRAME, 1_887);
    let read = |bytes, input: &[u8]| {
        let mut budget = Budget::new(bytes);
        let read = OutToKeyd::read(input, &mut budget).map(|frame| frame.is_some());
        (read, budget.remaining())
    };
    let mut request = Vec::new();
    let fields = vec![0x62; 65_536];
    let frame = sign_dkim(&[0x61; 253], &fields);
    frame.write(&mut request).unwrap();
    assert_eq!(read(65_831, &request), (Ok(true), 0));
    // An unfinished frame costs nothing.
    assert_eq!(read(65_831, &request[..5]), (Ok(false), 65_831));
    assert_eq!(read(65_831, &request[..65_830]), (Ok(false), 65_831));
    assert_eq!(read(65_830, &request[..5]).0, Err(FrameError::OverBudget));
    let read = |bytes, input: &[u8]| {
        let mut budget = Budget::new(bytes);
        let read = KeydToOut::read(input, &mut budget).map(|frame| frame.is_some());
        (read, budget.remaining())
    };
    let mut answer = Vec::new();
    signatures(&[0x55; 1_880]).write(&mut answer).unwrap();
    assert_eq!(read(1_887, &answer), (Ok(true), 0));
    assert_eq!(read(1_887, &answer[..1_886]), (Ok(false), 1_887));
    assert_eq!(read(1_886, &answer[..5]).0, Err(FrameError::OverBudget));
}

/// Compiles only for a type without a `Debug`, as in `refused.rs`.
trait NoDebug<Marker> {
    fn has_none() {}
}
struct WithDebug;
impl<T> NoDebug<()> for T {}
impl<T: Debug> NoDebug<WithDebug> for T {}

#[test]
fn inv_7_no_frame_of_edge_out_has_a_debug() {
    <OutToKeyd as NoDebug<_>>::has_none();
    <SignDkim as NoDebug<_>>::has_none();
    <KeydToOut as NoDebug<_>>::has_none();
    <DkimSignatures as NoDebug<_>>::has_none();
}

fn input() -> impl Strategy<Value = Vec<u8>> {
    let kinds = prop::sample::select(vec![0x11, 0x12, 0x13, 0x93, 0x9f]);
    let with_header = (0..80_usize, kinds, vec(any::<u8>(), 0..80))
        .prop_map(|(len, kind, body)| [header(len, kind), body].concat());
    let whole = (vec(any::<u8>(), 0..9), vec(any::<u8>(), 0..30)).prop_map(|(domain, fields)| {
        let counts =
            [domain.len(), fields.len()].map(|count| [u8::try_from(count).unwrap_or(u8::MAX)]);
        framed(
            SIGN_DKIM,
            &[&counts[0], &domain, &[7; 32], &counts[1], &fields],
        )
    });
    prop_oneof![vec(any::<u8>(), 0..80), with_header, whole]
}

/// The first answer that is not "more bytes are needed", when the input comes one byte more at a time.
fn grown<'a, T>(input: &'a [u8], read: impl Fn(&'a [u8]) -> Answer<T>) -> Answer<T> {
    (0..=input.len())
        .map(|end| read(&input[..end]))
        .find(|answer| !matches!(answer, Ok(None)))
        .unwrap_or(Ok(None))
}

proptest! {
    #[test]
    fn a_dkim_frame_that_is_written_is_read_again(
        domain in vec(any::<u8>(), 1..=253),
        fields in vec(any::<u8>(), 1..=1_880),
    ) {
        let mut bytes = Vec::new();
        let frame = sign_dkim(&domain, &fields);
        prop_assert_eq!(frame.write(&mut bytes), Ok(()));
        prop_assert!(from_out(&bytes) == Ok(Some((frame, bytes.len()))));
        bytes.clear();
        let frame = signatures(&fields);
        prop_assert_eq!(frame.write(&mut bytes), Ok(()));
        prop_assert!(to_out(&bytes) == Ok(Some((frame, bytes.len()))));
    }

    /// And what is accepted has one form.
    #[test]
    fn inv_5_any_bytes_give_edge_out_one_answer_however_they_are_cut(input in input()) {
        let request = from_out(&input);
        prop_assert!(grown(&input, from_out) == request);
        if let Ok(Some((frame, taken))) = request {
            let mut again = Vec::new();
            prop_assert_eq!(frame.write(&mut again), Ok(()));
            prop_assert_eq!(&again, &input[..taken]);
        }
        let answer = to_out(&input);
        prop_assert!(grown(&input, to_out) == answer);
        if let Ok(Some((frame, taken))) = answer {
            let mut again = Vec::new();
            prop_assert_eq!(frame.write(&mut again), Ok(()));
            prop_assert_eq!(&again, &input[..taken]);
        }
    }
}
