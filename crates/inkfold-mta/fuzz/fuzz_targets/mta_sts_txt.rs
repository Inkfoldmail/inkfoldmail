#![forbid(unsafe_code)]
#![no_main]
//! Any bytes as the TXT records at `_mta-sts`: `0x00` ends a record and `0x01` a string of it.

use inkfold_mta::sts::{Budget, read_txt};
use libfuzzer_sys::fuzz_target;

/// Too little for the longest input, so that the end of a budget is reached too.
const BUDGET: usize = 4_000;

fuzz_target!(|input: &[u8]| {
    let records: Vec<Vec<&[u8]>> = input
        .split(|&b| b == 0)
        .map(|record| record.split(|&b| b == 1).collect())
        .collect();
    let records: Vec<&[&[u8]]> = records.iter().map(Vec::as_slice).collect();
    let bytes: usize = records.iter().copied().flatten().map(|s| s.len()).sum();
    let read = read_txt(&records, &mut Budget::new(BUDGET));
    assert_eq!(read.is_err(), bytes > BUDGET);
});
