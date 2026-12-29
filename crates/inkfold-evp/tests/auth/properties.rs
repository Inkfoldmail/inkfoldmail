//! What holds for any bytes. A frame that is written is read again: `bytes.rs` has every type at both ends, and
//! here any body behind a right header is read, and written again.

use inkfold_evp::{AuthToCore, Budget, FrameError};
use proptest::collection::vec;
use proptest::prelude::*;

use crate::{ANSWERS, Answer, QUESTIONS, answer_again, framed, header, question_again};

/// The answer to a stream that arrives in pieces, which end at `cuts`: the first that is not "more bytes are
/// needed". The caller asks again with all that has arrived.
fn in_pieces<T>(input: &[u8], cuts: &[usize], read: impl Fn(&[u8]) -> Answer<T>) -> Answer<T> {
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
    let types = QUESTIONS.into_iter().chain(ANSWERS).collect::<Vec<_>>();
    let with_header = (
        prop::sample::select(types),
        0..12_usize,
        vec(any::<u8>(), 330),
    )
        .prop_map(|((kind, smallest, largest), more, body)| {
            let len = (smallest + more).min(largest + 1);
            [&header(len, kind), &body[..len - 1]].concat()
        });
    prop_oneof![1 => vec(any::<u8>(), 0..70), 4 => with_header]
}

proptest! {
    /// And what is accepted has one form: written again it gives the bytes that were taken.
    #[test]
    fn inv_5_any_bytes_give_one_answer_however_they_are_cut(
        input in input(),
        cuts in vec(any::<usize>(), 0..6),
    ) {
        for read in [question_again, answer_again] {
            let whole = read(&input);
            prop_assert_eq!(&in_pieces(&input, &cuts, read), &whole);
            if let Ok(Some((again, taken))) = whole {
                prop_assert_eq!(&again, &input[..taken]);
            }
        }
    }

    /// The questions with the shortest `now` have no other rule for their bytes, so each of them is read.
    #[test]
    fn a_question_with_any_bytes_behind_its_time_is_read(now in 0..0x80_u8, rest in vec(any::<u8>(), 234)) {
        for (kind, smallest, largest) in QUESTIONS.into_iter().filter(|(_, smallest, largest)| smallest < largest) {
            let bytes = framed(kind, &[&[now], &rest[..smallest - 2]]);
            prop_assert_eq!(question_again(&bytes), Ok(Some((bytes.clone(), 4 + smallest))));
            prop_assert_eq!(largest, smallest + 9);
        }
    }

    /// A short budget gives one answer too, however the bytes are cut.
    #[test]
    fn inv_5_a_budget_gives_one_answer_however_the_bytes_are_cut(
        input in input(),
        cuts in vec(any::<usize>(), 0..6),
        bytes in 0..330_usize,
    ) {
        let read = |input: &[u8]| {
            let answer = AuthToCore::read(input, &mut Budget::new(bytes))?;
            Ok(answer.map(|(_, taken)| ((), taken)))
        };
        let whole = read(&input);
        prop_assert_eq!(&in_pieces(&input, &cuts, read), &whole);
        if let Ok(Some(((), taken))) = whole {
            prop_assert!(taken <= bytes);
        } else if bytes < 4 && !input.is_empty() {
            prop_assert_eq!(whole, Err(FrameError::OverBudget));
        }
    }
}
