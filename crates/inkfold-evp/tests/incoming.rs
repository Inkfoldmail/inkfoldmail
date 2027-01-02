#![forbid(unsafe_code)]
//! The bounded reader (card T15d1), through the public interface only. The memory itself is tested in the module.

use std::time::Duration;

use inkfold_evp::{
    Ack, Budget, Directory, FrameError, Incoming, KeyBundle, LARGEST_FRAME, Nack, Uuid,
    VaultToEdge, Welcome,
};
use proptest::array::uniform16;
use proptest::collection::vec;
use proptest::prelude::*;

const MIB: usize = 1 << 20;
const PONG: [u8; 5] = [0, 0, 0, 1, 0x88];

fn at(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}

fn whole() -> Budget {
    Budget::new(LARGEST_FRAME)
}

fn bytes(frame: VaultToEdge) -> Vec<u8> {
    let mut out = Vec::new();
    assert_eq!(frame.write(&mut out), Ok(()));
    out
}

/// The bytes of a random frame.
fn frame() -> impl Strategy<Value = Vec<u8>> {
    let ids = (uniform16(any::<u8>()), uniform16(any::<u8>()));
    prop_oneof![
        Just(PONG.to_vec()),
        any::<u16>().prop_map(|proto| bytes(VaultToEdge::Welcome(Welcome { proto }))),
        ids.prop_map(|(delivery_id, account)| {
            let account = Uuid(account);
            bytes(VaultToEdge::Ack(Ack {
                delivery_id,
                account,
            }))
        }),
        (ids, any::<(u32, u16)>()).prop_map(|((delivery_id, account), (retry_after_s, code))| {
            let account = Uuid(account);
            bytes(VaultToEdge::Nack(Nack {
                delivery_id,
                account,
                retry_after_s,
                code,
            }))
        }),
        vec(any::<u8>(), 0..300)
            .prop_map(|signed| bytes(VaultToEdge::Directory(Directory { signed: &signed }))),
        vec(any::<u8>(), 0..300)
            .prop_map(|signed| bytes(VaultToEdge::KeyBundle(KeyBundle { signed: &signed }))),
    ]
}

proptest! {
    /// Each piece is used up, whatever it cuts, and the frames are those that were sent.
    #[test]
    fn frames_that_are_cut_anywhere_are_the_same_frames(
        frames in vec(frame(), 0..8),
        cuts in vec(any::<usize>(), 0..12),
    ) {
        let stream = frames.concat();
        let mut cuts: Vec<_> = cuts.iter().map(|cut| cut % (stream.len() + 1)).collect();
        cuts.extend([0, stream.len()]);
        cuts.sort_unstable();

        let mut incoming = Incoming::new();
        let mut got = Vec::new();
        for ends in cuts.windows(2) {
            let mut input = &stream[ends[0]..ends[1]];
            loop {
                let mut budget = whole();
                let Some(frame) = incoming.next(&mut input, at(0), &mut budget).unwrap() else {
                    prop_assert_eq!(budget.remaining(), LARGEST_FRAME);
                    break;
                };
                let frame = bytes(frame);
                // It pays once, although the header is looked at twice.
                prop_assert_eq!(budget.remaining(), LARGEST_FRAME - frame.len());
                got.push(frame);
            }
            prop_assert!(input.is_empty());
        }
        prop_assert_eq!(got, frames);
        prop_assert_eq!(incoming.began(), None);
    }
}

#[test]
fn inv_5_a_refused_header_leaves_what_is_behind_it() {
    let header = |len: u32, kind: u8| {
        let [a, b, c, d] = len.to_be_bytes();
        [a, b, c, d, kind]
    };
    let mut cases = vec![
        (header(0, 0x82), LARGEST_FRAME, FrameError::Length),
        // The 33 of an `Ack`, written little-endian.
        ([0x21, 0, 0, 0, 0x82], LARGEST_FRAME, FrameError::Length),
        (header(33, 0x82), 36, FrameError::OverBudget),
    ];
    for kind in [0, 0x80, 0x86, 0x8d, 0x0a, 0xff] {
        cases.push((header(33, kind), LARGEST_FRAME, FrameError::UnknownType));
    }
    for (len, kind) in [
        (33, 0x01),
        (103, 0x02),
        (35, 0x03),
        (2, 0x04),
        (34, 0x05),
        (1, 0x06),
        (3, 0x07),
        (1, 0x08),
        (18, 0x09),
    ] {
        cases.push((header(len, kind), LARGEST_FRAME, FrameError::WrongDirection));
    }
    cases.push((header(33, 0x81), LARGEST_FRAME, FrameError::Length));
    cases.push((header(398_645, 0x84), LARGEST_FRAME, FrameError::Length));
    // One below the smallest and one above the largest `len` (SCR-036, decision 8; SCR-055, decision 2).
    for (kind, smallest, largest) in [
        (0x81, 2, 4),
        (0x82, 33, 33),
        (0x83, 35, 41),
        (0x85, 2, 1_048_576),
        (0x87, 67, 79),
        (0x88, 1, 1),
        (0x89, 3, 65_540),
        (0x8a, 1, 1),
        (0x8b, 33, 33),
    ] {
        for len in [smallest - 1, largest + 1] {
            cases.push((header(len, kind), LARGEST_FRAME, FrameError::Length));
        }
    }
    for (header, budget, error) in cases {
        let stream = [&header[..], &vec![0; MIB]].concat();
        let mut input = &stream[..];
        let mut incoming = Incoming::new();
        let answer = incoming.next(&mut input, at(0), &mut Budget::new(budget));
        assert!(answer == Err(error), "{header:?}");
        assert_eq!(input.len(), MIB, "{header:?}");
    }
}

#[test]
fn inv_5_a_length_of_nothing_is_refused_at_four_bytes() {
    let mut incoming = Incoming::new();
    assert!(incoming.next(&mut &[0, 0, 0][..], at(0), &mut whole()) == Ok(None));
    let answer = incoming.next(&mut &[0][..], at(0), &mut whole());
    assert!(answer == Err(FrameError::Length));
}

#[test]
fn inv_5_the_largest_frame_leaves_the_first_byte_of_the_next_one() {
    let signed = vec![7; 1_048_572];
    let mut stream = bytes(VaultToEdge::KeyBundle(KeyBundle { signed: &signed }));
    assert_eq!(stream.len(), 1_048_580);
    stream.extend(PONG);

    let mut incoming = Incoming::new();
    let mut input = &stream[..5];
    assert!(incoming.next(&mut input, at(0), &mut whole()) == Ok(None));
    let mut input = &stream[5..];
    let frame = incoming.next(&mut input, at(0), &mut whole()).unwrap();
    assert!(frame == Some(VaultToEdge::KeyBundle(KeyBundle { signed: &signed })));
    assert_eq!(input, PONG);
    assert!(incoming.next(&mut input, at(0), &mut whole()) == Ok(Some(VaultToEdge::Pong)));
}

#[test]
fn a_frame_began_with_its_first_byte() {
    let mut incoming = Incoming::new();
    assert_eq!(incoming.began(), None);
    assert!(incoming.next(&mut &[][..], at(1), &mut whole()) == Ok(None));
    assert_eq!(incoming.began(), None);

    let stream = bytes(VaultToEdge::KeyBundle(KeyBundle { signed: &[1, 2, 3] }));
    let pieces = [&stream[..1], &[], &stream[1..5], &stream[5..8]];
    for (now, mut piece) in (2..).zip(pieces) {
        assert!(incoming.next(&mut piece, at(now), &mut whole()) == Ok(None));
        assert_eq!(incoming.began(), Some(at(2)));
    }
    let frame = incoming.next(&mut &stream[8..], at(9), &mut whole());
    assert!(frame.unwrap().is_some());
    assert_eq!(incoming.began(), None);

    assert!(incoming.next(&mut &PONG[..1], at(10), &mut whole()) == Ok(None));
    assert_eq!(incoming.began(), Some(at(10)));
}
