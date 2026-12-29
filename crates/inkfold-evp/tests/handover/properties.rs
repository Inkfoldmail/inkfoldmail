//! What holds for any frame and for any bytes.

use inkfold_evp::{
    Budget, EdgeSig, FrameError, Piece, Record, SessionToSpool, SpoolToSession, Uuid,
};
use proptest::array::{uniform5, uniform16, uniform32};
use proptest::collection::vec;
use proptest::prelude::*;

use crate::{Answer, from_session, from_spool, header};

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

fn round_trip(frame: SessionToSpool) {
    let mut bytes = Vec::new();
    assert_eq!(frame.write(&mut bytes), Ok(()));
    assert!(from_session(&bytes) == Ok(Some((frame, bytes.len()))));
}

/// Any bytes, any bytes behind a header that often fits them, and a `Record` with small numbers.
fn input() -> impl Strategy<Value = Vec<u8>> {
    let kinds = prop_oneof![
        prop::sample::select(vec![0x21, 0x22, 0x23, 0x24, 0xa1, 0xaf]),
        any::<u8>(),
    ];
    let with_header = (0..70_usize, kinds, vec(any::<u8>(), 0..70))
        .prop_map(|(len, kind, body)| [header(len, kind), body].concat());
    let answers = (1..=2_usize, prop::sample::select(vec![0xa1, 0xaf]), 0..6_u8)
        .prop_map(|(len, kind, code)| [header(len, kind), vec![code]].concat());
    let records = (vec(any::<u8>(), 32), vec(0..0x90_u8, 6..9))
        .prop_map(|(ids, numbers)| [header(39, 0x21), ids, numbers].concat());
    prop_oneof![vec(any::<u8>(), 0..70), with_header, answers, records]
}

proptest! {
    #[test]
    fn a_frame_that_is_written_is_read_again(
        (delivery_id, account) in (uniform16(any::<u8>()), uniform16(any::<u8>())),
        (numbers, shifts) in (uniform5(any::<u32>()), uniform5(0..32_u32)),
        bytes in vec(any::<u8>(), 1..=600),
        halves in (uniform32(any::<u8>()), uniform32(any::<u8>())),
    ) {
        // So that short numbers come up as often as long ones.
        let number = |place: usize| numbers[place] >> shifts[place];
        round_trip(SessionToSpool::Record(Record {
            delivery_id,
            account: Uuid(account),
            routing: &bytes[1..],
            seal_epoch: number(0),
            pkesk_len: number(1),
            envelope_len: number(2),
            seipd_len: number(3),
            previews_len: number(4),
        }));
        round_trip(SessionToSpool::Piece(Piece { bytes: &bytes }));
        round_trip(SessionToSpool::EdgeSig(EdgeSig { edge_sig: [halves.0, halves.1] }));
    }

    /// And what is accepted has one form: written again it gives the bytes that were taken.
    #[test]
    fn inv_5_any_bytes_give_one_answer_however_they_are_cut(
        input in input(),
        cuts in vec(any::<usize>(), 0..6),
    ) {
        let sent = from_session(&input);
        prop_assert!(in_pieces(&input, &cuts, from_session) == sent);
        if let Ok(Some((frame, taken))) = sent {
            let mut again = Vec::new();
            prop_assert_eq!(frame.write(&mut again), Ok(()));
            prop_assert_eq!(&again, &input[..taken]);
        }
        let answer = from_spool(&input);
        prop_assert!(in_pieces(&input, &cuts, from_spool) == answer);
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
        let read = |input| SessionToSpool::read(input, &mut Budget::new(bytes));
        let whole = read(&input);
        prop_assert!(in_pieces(&input, &cuts, read) == whole);
        if let Ok(Some((_, taken))) = whole {
            prop_assert!(taken <= bytes);
        } else if bytes < 4 && !input.is_empty() {
            prop_assert!(whole == Err(FrameError::OverBudget));
        }
        let read = |input| SpoolToSession::read(input, &mut Budget::new(bytes));
        prop_assert!(in_pieces(&input, &cuts, read) == read(&input));
    }
}
