#![forbid(unsafe_code)]
#![no_main]
//! Any bytes as a routing record. What is accepted encodes to the same bytes, and a read takes the length of
//! the input out of the budget or nothing.

use inkfold_wire::{Budget, RoutingError, RoutingRecord};
use libfuzzer_sys::fuzz_target;

/// Longer than a record, and below the length that the smoke test allows an input.
const BUDGET: Budget = Budget {
    bytes: 64,
    items: 0,
    depth: 0,
};

fuzz_target!(|input: &[u8]| {
    let mut left = BUDGET;
    let result = RoutingRecord::read(input, &mut left);

    let covered = input.len() <= BUDGET.bytes;
    assert_eq!(result == Err(RoutingError::OverBudget), !covered);
    let spent = if covered { input.len() } else { 0 };
    assert_eq!(BUDGET.bytes - left.bytes, spent);

    if let Ok(record) = result {
        assert_eq!(record.to_bytes(), input);
    }
});
