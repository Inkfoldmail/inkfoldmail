//! What holds for any bytes.

use inkfold_evp::{Budget, FrameError, StagingToSpool};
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

/// Any bytes, and any bytes behind a header that often fits them.
fn input() -> impl Strategy<Value = Vec<u8>> {
    let kinds = prop_oneof![
        prop::sample::select(vec![0x25, 0x26, 0xa2, 0xaf]),
        any::<u8>(),
    ];
    let with_header = (0..70_usize, kinds, vec(any::<u8>(), 0..70))
        .prop_map(|(len, kind, body)| [header(len, kind), body].concat());
    let pieces = (
        prop::sample::select(vec![0x25, 0xa2]),
        vec(any::<u8>(), 1..60),
    )
        .prop_map(|(kind, bytes)| {
            let [.., length] = bytes.len().to_be_bytes();
            [header(bytes.len() + 2, kind), vec![length], bytes].concat()
        });
    prop_oneof![vec(any::<u8>(), 0..70), with_header, pieces]
}

proptest! {
    /// And what is accepted has one form: written again it gives the bytes that were taken.
    #[test]
    fn inv_5_any_bytes_give_one_answer_however_they_are_cut(
        input in input(),
        cuts in vec(any::<usize>(), 0..6),
        bytes in 0..80_usize,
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
        // A short budget gives one answer too.
        let read = |input| StagingToSpool::read(input, &mut Budget::new(bytes));
        let whole = read(&input);
        prop_assert!(in_pieces(&input, &cuts, read) == whole);
        if let Ok(Some((_, taken))) = whole {
            prop_assert!(taken <= bytes);
        } else if bytes < 4 && !input.is_empty() {
            prop_assert!(whole == Err(FrameError::OverBudget));
        }
    }
}
