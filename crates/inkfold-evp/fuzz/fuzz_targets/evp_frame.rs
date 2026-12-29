#![forbid(unsafe_code)]
#![no_main]
//! Any bytes as frames of both directions, on the link to the vault and on the socket of `edge-keyd`: as they
//! are, and with a right `len` in front, since random bytes rarely carry one. A frame that is accepted costs
//! its bytes and has one form: written again it gives them.

use inkfold_evp::{Budget, EdgeToVault, FrameError, KeydToSession, SessionToKeyd, VaultToEdge};
use libfuzzer_sys::fuzz_target;

const BUDGET: usize = 1 << 21;

fn read(input: &[u8]) {
    let mut budget = Budget::new(BUDGET);
    let answer = EdgeToVault::read(input, &mut budget);
    check(input, &budget, answer, |frame, out| frame.write(out));
    let mut budget = Budget::new(BUDGET);
    let answer = VaultToEdge::read(input, &mut budget);
    check(input, &budget, answer, |frame, out| frame.write(out));
    let mut budget = Budget::new(BUDGET);
    let answer = SessionToKeyd::read(input, &mut budget);
    check(input, &budget, answer, |frame, out| frame.write(out));
    let mut budget = Budget::new(BUDGET);
    let answer = KeydToSession::read(input, &mut budget);
    check(input, &budget, answer, |frame, out| frame.write(out));
}

fn check<T>(
    input: &[u8],
    budget: &Budget,
    answer: Result<Option<(T, usize)>, FrameError>,
    write: impl Fn(&T, &mut Vec<u8>) -> Result<(), FrameError>,
) {
    let cost = BUDGET - budget.remaining();
    match answer {
        Ok(Some((frame, taken))) => {
            assert_eq!(cost, taken);
            let mut again = Vec::new();
            write(&frame, &mut again).unwrap();
            assert_eq!(again, input[..taken]);
        }
        Ok(None) => assert_eq!(cost, 0),
        Err(error) => {
            assert_ne!(error, FrameError::OverBudget);
            assert!(cost <= input.len());
        }
    }
}

fuzz_target!(|input: &[u8]| {
    read(input);
    let len = u32::try_from(input.len()).unwrap();
    read(&[&len.to_be_bytes(), input].concat());
});
