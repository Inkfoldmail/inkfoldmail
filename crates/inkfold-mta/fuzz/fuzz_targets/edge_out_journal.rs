#![forbid(unsafe_code)]
#![no_main]
//! Any bytes as a journal of `edge-out`: as they are, and with the right hashes put in, since random bytes never carry
//! one. A journal that is accepted gives the same bytes when it is written again, but for a torn line at its end.

use inkfold_mta::store::{Budget, FileName, Id, read_journal};
use libfuzzer_sys::fuzz_target;

const HEAD: usize = 162;
const LINE: usize = 257;
const HASH: usize = 32;
/// Too little for the longest input, so that the end of a budget is reached too.
const BUDGET: usize = 3_000;

fn read(journal: &[u8]) {
    // The name that the head asks for, or the target would rarely get past it.
    let array = |at: usize| {
        journal
            .get(at..at + 16)
            .map(|bytes| bytes.try_into().unwrap())
    };
    let number = journal.get(5..13).map(|bytes| bytes.try_into().unwrap());
    let name = FileName {
        number: u64::from_be_bytes(number.unwrap_or_default()),
        id: Id {
            submission: array(13).unwrap_or_default(),
            account: array(29).unwrap_or_default(),
        },
    };
    let mut budget = Budget::new(BUDGET);
    let result = read_journal(journal, journal.len() as u64, &name, &mut budget);
    assert!(budget.remaining() <= BUDGET);
    let Ok(stored) = result else { return };
    let whole = journal.len() - stored.torn;
    assert_eq!(BUDGET - budget.remaining(), whole);
    assert!(stored.torn < LINE);
    assert_eq!(whole, HEAD + LINE * stored.lines.len());
    assert_eq!(stored.encode().unwrap(), journal[..whole]);
}

fn with_right_hashes(input: &[u8]) -> Vec<u8> {
    let mut bytes = input.to_vec();
    let Some((head, lines)) = bytes.split_at_mut_checked(HEAD) else {
        return bytes;
    };
    let (hashed, hash) = head.split_at_mut(HEAD - HASH);
    let mut before = *blake3::hash(hashed).as_bytes();
    hash.copy_from_slice(&before);
    for line in lines.chunks_exact_mut(LINE) {
        let (hashed, hash) = line.split_at_mut(LINE - HASH);
        before = *blake3::Hasher::new()
            .update(&before)
            .update(hashed)
            .finalize()
            .as_bytes();
        hash.copy_from_slice(&before);
    }
    bytes
}

fuzz_target!(|input: &[u8]| {
    read(input);
    read(&with_right_hashes(input));
});
