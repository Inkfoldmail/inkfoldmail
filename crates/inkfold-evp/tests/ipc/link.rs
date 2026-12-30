//! The frames of a connection of `edge-spool` to `edge-keyd` (SCR-084, decision 3) and the times of decision 6. The
//! bytes are those of the request's worked example. The budgets, 54 and 69, are written out again here.

use core::fmt::Debug;
use core::time::Duration;

use inkfold_evp::{
    AuthToCore, Budget, CoreToAuth, EdgeToVault, FrameError, HANDSHAKE, KEYD_READ, KEYD_WRITE,
    KeydToOut, KeydToSession, KeydToSpool, LinkSignature, OutToKeyd, Refusal, SIGN_LINK_WAIT,
    SessionToKeyd, SessionToSpool, SignLink, SpoolToKeyd, SpoolToSession, VaultToEdge,
};
use proptest::array::uniform32;
use proptest::collection::vec;
use proptest::prelude::*;

use crate::{Answer, H, REFUSED, framed, header};

const SIGN_LINK: u8 = 0x15;
const LINK_SIGNATURE: u8 = 0x95;

/// `SignLink` for the hash `00` to `1f`, 38 bytes.
const REQUEST_32: &str =
    "000000221520000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
/// For the hash `00` to `2f`, 54 bytes.
const REQUEST_48: &str = "000000321530000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
     202122232425262728292a2b2c2d2e2f";
/// The two halves of the signature for each.
const SIGNATURE_32: [&str; 2] = [
    "69b15932d9c5129274b7e6c5454e3458169381cb574056abfb5a9c1fc00f42cd",
    "f2c673501b86d86216284a2e7dc2c4d2d593cb018be8e316ae4bbb2338edde00",
];
const SIGNATURE_48: [&str; 2] = [
    "74ff027888a7d9889b0a42c7024a65c54339f7aec4d8891214e03aa810c0e2ca",
    "d5da0f1a1b83ab2c71cda39ce4252187236a658e547a870c1b49c2a447b42e07",
];

fn hex(text: &str) -> Vec<u8> {
    let digit = |byte: &u8| match byte {
        b'0'..=b'9' => byte - b'0',
        _ => byte - b'a' + 10,
    };
    let digits = text.as_bytes().chunks(2);
    digits
        .map(|two| two.iter().fold(0, |value, byte| (value << 4) | digit(byte)))
        .collect()
}

fn from_spool(input: &[u8]) -> Answer<SpoolToKeyd<'_>> {
    SpoolToKeyd::read(input, &mut Budget::new(54))
}

fn to_spool(input: &[u8]) -> Answer<KeydToSpool> {
    KeydToSpool::read(input, &mut Budget::new(69))
}

fn sign_link(transcript_hash: &[u8]) -> SpoolToKeyd<'_> {
    SpoolToKeyd::SignLink(SignLink { transcript_hash })
}

#[test]
fn the_worked_example_both_ways() {
    let long: Vec<u8> = (0..48).collect();
    for (hash, text, size) in [(&H[..], REQUEST_32, 38), (&long, REQUEST_48, 54)] {
        let (frame, bytes) = (sign_link(hash), hex(text));
        assert_eq!(bytes.len(), size);
        let mut written = Vec::new();
        assert_eq!(frame.write(&mut written), Ok(()));
        assert_eq!(written, bytes);
        assert!(from_spool(&bytes) == Ok(Some((frame, size))));
    }
    let mut answers: Vec<_> = [SIGNATURE_32, SIGNATURE_48]
        .map(|halves| {
            let signature = halves.map(|half| hex(half).try_into().unwrap());
            let bytes = hex(&["0000004195", halves[0], halves[1]].concat());
            assert_eq!(bytes.len(), 69);
            (
                KeydToSpool::LinkSignature(LinkSignature { signature }),
                bytes,
            )
        })
        .into();
    for (code, byte) in [
        (Refusal::OverLimit, 2),
        (Refusal::WrongValue, 3),
        (Refusal::Failed, 4),
    ] {
        answers.push((KeydToSpool::Refused(code), vec![0, 0, 0, 2, 0x9f, byte]));
    }
    for (frame, bytes) in answers {
        let mut written = Vec::new();
        assert_eq!(frame.write(&mut written), Ok(()));
        assert_eq!(written, bytes);
        assert!(to_spool(&bytes) == Ok(Some((frame, bytes.len()))));
    }
}

#[test]
fn inv_5_a_length_above_the_largest_of_the_reader_is_refused_at_four_bytes_for_edge_spool() {
    let check = |error: fn(&[u8]) -> Option<FrameError>, largest| {
        for len in [0, largest + 1, 0xffff_ffff] {
            let len = &header(len, 0)[..4];
            assert_eq!(error(len), Some(FrameError::Length), "{len:?}");
            assert_eq!(error(&len[..3]), None, "{len:?}");
        }
        assert_eq!(error(&header(largest, 0)[..4]), None);
    };
    check(|input| from_spool(input).err(), 50);
    check(|input| to_spool(input).err(), 65);
}

#[test]
fn inv_5_a_length_outside_the_limits_of_its_type_is_refused_at_five_bytes_for_edge_spool() {
    let check =
        |error: fn(&[u8]) -> Option<FrameError>, kind, refused: &[usize], read: &[usize]| {
            for &len in refused {
                let found = error(&header(len, kind));
                assert_eq!(found, Some(FrameError::Length), "{kind:#x} {len}");
            }
            for &len in read {
                assert_eq!(error(&header(len, kind)), None, "{kind:#x} {len}");
            }
        };
    let request = |input: &[u8]| from_spool(input).err();
    check(request, SIGN_LINK, &[0, 33, 51], &[34, 50]);
    let answer = |input: &[u8]| to_spool(input).err();
    check(answer, LINK_SIGNATURE, &[0, 64, 66], &[65]);
    check(answer, REFUSED, &[0, 1, 3], &[2]);
}

/// `edge-keyd` answers the lengths between the two with a code, so the reader takes them.
#[test]
fn a_hash_of_32_to_48_bytes_is_read_and_no_other_is_written() {
    let bytes = [0xcc; 49];
    for count in 32..=48_u8 {
        let hash = &bytes[..usize::from(count)];
        let frame = framed(SIGN_LINK, &[&[count], hash]);
        assert!(from_spool(&frame) == Ok(Some((sign_link(hash), frame.len()))));
    }
    let mut written = vec![1, 2, 3];
    for count in [0, 31, 49] {
        let refused = sign_link(&bytes[..count]).write(&mut written);
        assert_eq!(refused, Err(FrameError::Length), "{count}");
    }
    assert_eq!(written, [1, 2, 3]);
}

#[test]
fn inv_5_a_body_with_another_form_is_refused_for_edge_spool() {
    // A count below and above what `len` leaves, and one written in two bytes.
    for (count, hash) in [(&[31][..], 32), (&[33], 32), (&[47], 48), (&[49], 48)] {
        let input = framed(SIGN_LINK, &[count, &[0xcc; 48][..hash]]);
        assert_eq!(
            from_spool(&input).err(),
            Some(FrameError::Body),
            "{count:?}"
        );
    }
    let input = framed(SIGN_LINK, &[&[0xa0, 0], &H]);
    assert_eq!(from_spool(&input).err(), Some(FrameError::Body));
    for code in [0, 5, 255] {
        let input = framed(REFUSED, &[&[code]]);
        assert_eq!(to_spool(&input).err(), Some(FrameError::Body), "{code}");
    }
}

/// A `len` of 1 fits none of the three. The requests and the signatures of the other callers are unknown here.
#[test]
fn each_of_the_256_types_is_known_in_one_direction_at_most_for_edge_spool() {
    for kind in 0..=u8::MAX {
        let expected = match kind {
            0x15 => (FrameError::Length, FrameError::WrongDirection),
            0x95 | 0x9f => (FrameError::WrongDirection, FrameError::Length),
            _ => (FrameError::UnknownType, FrameError::UnknownType),
        };
        let input = header(1, kind);
        let found = (from_spool(&input).err(), to_spool(&input).err());
        assert_eq!(found, (Some(expected.0), Some(expected.1)), "{kind:#04x}");
    }
}

/// The same bytes never mean two signatures.
#[test]
fn no_other_reader_knows_the_two_new_types() {
    macro_rules! errors {
        ($input:expr, $($reader:ident)*) => {
            [$($reader::read($input, &mut Budget::new(1_000)).err()),*]
        };
    }
    for kind in [SIGN_LINK, LINK_SIGNATURE] {
        // 2 is within the largest `len` of every reader.
        let input = header(2, kind);
        let found = errors!(&input, EdgeToVault VaultToEdge SessionToKeyd KeydToSession OutToKeyd
            KeydToOut SessionToSpool SpoolToSession CoreToAuth AuthToCore);
        assert_eq!(found, [Some(FrameError::UnknownType); 10], "{kind:#04x}");
    }
}

/// Whether there is a frame or an error, and what is left of the budget.
type Read = (Result<bool, FrameError>, usize);

#[test]
fn inv_5_54_and_69_bytes_are_enough_and_one_less_is_refused_before_the_body() {
    assert_eq!(SpoolToKeyd::LARGEST_FRAME, 54);
    assert_eq!(KeydToSpool::LARGEST_FRAME, 69);
    let request = |bytes, input: &[u8]| {
        let mut budget = Budget::new(bytes);
        let read = SpoolToKeyd::read(input, &mut budget).map(|frame| frame.is_some());
        (read, budget.remaining())
    };
    let answer = |bytes, input: &[u8]| {
        let mut budget = Budget::new(bytes);
        let read = KeydToSpool::read(input, &mut budget).map(|frame| frame.is_some());
        (read, budget.remaining())
    };
    let check = |read: fn(usize, &[u8]) -> Read, frame: &[u8]| {
        let size = frame.len();
        assert_eq!(read(size, frame), (Ok(true), 0));
        // An unfinished frame costs nothing.
        for end in 0..size {
            assert_eq!(read(size, &frame[..end]), (Ok(false), size), "{end}");
        }
        assert_eq!(read(size - 1, &frame[..5]).0, Err(FrameError::OverBudget));
    };
    check(request, &hex(REQUEST_48));
    check(answer, &framed(LINK_SIGNATURE, &[&[0x55; 64]]));
}

/// The three numbers of SCR-084, decision 6. That the daemon's third time fits in too is its own check at the start.
#[test]
fn the_times_of_the_signature_are_those_of_the_request() {
    assert_eq!(SIGN_LINK_WAIT, Duration::from_secs(5));
    assert_eq!(KEYD_READ, Duration::from_secs(1));
    assert_eq!(KEYD_WRITE, Duration::from_secs(1));
    assert!(SIGN_LINK_WAIT > KEYD_READ + KEYD_WRITE);
    assert!(SIGN_LINK_WAIT < HANDSHAKE);
}

/// Compiles only for a type without a `Debug`, as in `refused.rs`.
trait NoDebug<Marker> {
    fn has_none() {}
}
struct WithDebug;
impl<T> NoDebug<()> for T {}
impl<T: Debug> NoDebug<WithDebug> for T {}

#[test]
fn inv_7_no_frame_of_edge_spool_has_a_debug() {
    <SpoolToKeyd as NoDebug<_>>::has_none();
    <SignLink as NoDebug<_>>::has_none();
    <KeydToSpool as NoDebug<_>>::has_none();
    <LinkSignature as NoDebug<_>>::has_none();
}

fn input() -> impl Strategy<Value = Vec<u8>> {
    let kinds = prop::sample::select(vec![0x15, 0x95, 0x9f]);
    let with_header = (0..70_usize, kinds, vec(any::<u8>(), 0..70))
        .prop_map(|(len, kind, body)| [header(len, kind), body].concat());
    let request = (30..50_u8, vec(any::<u8>(), 32..=48))
        .prop_map(|(count, hash)| framed(SIGN_LINK, &[&[count], &hash]));
    prop_oneof![vec(any::<u8>(), 0..70), with_header, request]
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
    fn a_link_frame_that_is_written_is_read_again(
        hash in vec(any::<u8>(), 32..=48),
        signature in (uniform32(any::<u8>()), uniform32(any::<u8>())),
    ) {
        let mut bytes = Vec::new();
        prop_assert_eq!(sign_link(&hash).write(&mut bytes), Ok(()));
        prop_assert!(from_spool(&bytes) == Ok(Some((sign_link(&hash), bytes.len()))));
        bytes.clear();
        let frame = KeydToSpool::LinkSignature(LinkSignature { signature: signature.into() });
        prop_assert_eq!(frame.write(&mut bytes), Ok(()));
        prop_assert!(to_spool(&bytes) == Ok(Some((frame, bytes.len()))));
    }

    /// And what is accepted has one form.
    #[test]
    fn inv_5_any_bytes_give_edge_spool_one_answer_however_they_are_cut(input in input()) {
        let request = from_spool(&input);
        prop_assert!(grown(&input, from_spool) == request);
        if let Ok(Some((frame, taken))) = request {
            let mut again = Vec::new();
            prop_assert_eq!(frame.write(&mut again), Ok(()));
            prop_assert_eq!(&again, &input[..taken]);
        }
        let answer = to_spool(&input);
        prop_assert!(grown(&input, to_spool) == answer);
        if let Ok(Some((frame, taken))) = answer {
            let mut again = Vec::new();
            prop_assert_eq!(frame.write(&mut again), Ok(()));
            prop_assert_eq!(&again, &input[..taken]);
        }
    }
}
