//! What holds for any frame and for any bytes.

use inkfold_evp::{
    Budget, FrameError, KeydToSession, SealSignature, SessionToKeyd, SignSeal, SignTls,
    TlsSignature,
};
use proptest::array::uniform32;
use proptest::collection::vec;
use proptest::prelude::*;

use crate::{Answer, from_keyd, from_session, header};

/// The answer to a stream that arrives in pieces, which end at `cuts`: the first that is not "more bytes are
/// needed". The caller asks again with all that has arrived.
fn in_pieces<'a, T>(
    input: &'a [u8],
    cuts: &[usize],
    read: impl Fn(&'a [u8]) -> Answer<T>,
) -> Answer<T> {
    let mut ends: Vec<_> = cuts.iter().map(|cut| cut % (input.len() + 1)).collect();
    ends.sort_unstable();
    for end in ends {
        let answer = read(&input[..end]);
        if !matches!(answer, Ok(None)) {
            return answer;
        }
    }
    read(input)
}

fn request_round_trip(frame: SessionToKeyd) {
    let mut bytes = Vec::new();
    assert_eq!(frame.write(&mut bytes), Ok(()));
    assert!(from_session(&bytes) == Ok(Some((frame, bytes.len()))));
}

fn answer_round_trip(frame: KeydToSession) {
    let mut bytes = Vec::new();
    assert_eq!(frame.write(&mut bytes), Ok(()));
    assert!(from_keyd(&bytes) == Ok(Some((frame, bytes.len()))));
}

/// Any bytes, and any bytes behind a header that often fits them.
fn input() -> impl Strategy<Value = Vec<u8>> {
    let kinds = prop_oneof![
        prop::sample::select(vec![0x11, 0x12, 0x91, 0x92, 0x9f]),
        any::<u8>(),
    ];
    let with_header = (0..70_usize, kinds, vec(any::<u8>(), 0..70))
        .prop_map(|(len, kind, body)| [header(len, kind), body].concat());
    prop_oneof![vec(any::<u8>(), 0..70), with_header]
}

proptest! {
    #[test]
    fn a_frame_that_is_written_is_read_again(
        (scheme, seal_epoch, shift) in (any::<u16>(), any::<u32>(), 0..32_u32),
        hash in vec(any::<u8>(), 32..=48),
        (first, second) in (uniform32(any::<u8>()), uniform32(any::<u8>())),
        signature in vec(any::<u8>(), 1..=512),
    ) {
        // So that short numbers come up as often as long ones.
        let (scheme, seal_epoch) = (scheme >> (shift / 2), seal_epoch >> shift);
        request_round_trip(SessionToKeyd::SignTls(SignTls { scheme, transcript_hash: &hash }));
        request_round_trip(SessionToKeyd::SignSeal(SignSeal { seal_epoch, digest: first }));
        answer_round_trip(KeydToSession::TlsSignature(TlsSignature { signature: &signature }));
        answer_round_trip(KeydToSession::SealSignature(SealSignature { edge_sig: [first, second] }));
    }

    /// And what is accepted has one form: written again it gives the bytes that were taken.
    #[test]
    fn inv_5_any_bytes_give_one_answer_however_they_are_cut(
        input in input(),
        cuts in vec(any::<usize>(), 0..6),
    ) {
        let request = from_session(&input);
        prop_assert!(in_pieces(&input, &cuts, from_session) == request);
        if let Ok(Some((frame, taken))) = request {
            let mut again = Vec::new();
            prop_assert_eq!(frame.write(&mut again), Ok(()));
            prop_assert_eq!(&again, &input[..taken]);
        }
        let answer = from_keyd(&input);
        prop_assert!(in_pieces(&input, &cuts, from_keyd) == answer);
        if let Ok(Some((frame, taken))) = answer {
            let mut again = Vec::new();
            prop_assert_eq!(frame.write(&mut again), Ok(()));
            prop_assert_eq!(&again, &input[..taken]);
        }
    }

    /// A short budget gives one answer too, however the bytes are cut.
    #[test]
    fn inv_5_a_budget_gives_one_answer_however_the_bytes_are_cut(
        input in input(),
        cuts in vec(any::<usize>(), 0..6),
        bytes in 0..80_usize,
    ) {
        let read = |input| KeydToSession::read(input, &mut Budget::new(bytes));
        let whole = read(&input);
        prop_assert!(in_pieces(&input, &cuts, read) == whole);
        if let Ok(Some((_, taken))) = whole {
            prop_assert!(taken <= bytes);
        } else if bytes < 4 && !input.is_empty() {
            prop_assert!(whole == Err(FrameError::OverBudget));
        }
    }
}
