#![forbid(unsafe_code)]
#![no_main]
//! Any bytes into a type with a struct, a map and a list. What is read must come back the same after it is
//! written, and no error may leave more budget than there was.

use std::collections::BTreeMap;

use inkfold_wire::{Budget, ErrorName, read, write};
use libfuzzer_sys::fuzz_target;
use serde::{Deserialize, Serialize};

/// No float: `serde_json` does not promise that one comes back the same.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Node {
    id: String,
    small: u8,
    big: i64,
    error: Option<ErrorName>,
    flags: BTreeMap<String, bool>,
    parts: Vec<Node>,
}

const BUDGET: Budget = Budget {
    bytes: 1 << 16,
    items: 256,
    depth: 16,
};

fuzz_target!(|input: &[u8]| {
    let mut left = BUDGET;
    let result = read::<Node>(input, &mut left);
    assert!(left.bytes <= BUDGET.bytes && left.items <= BUDGET.items);
    if let Ok(node) = result {
        // A missing `error` is written as `null`, so the second text may be longer.
        let mut ample = Budget {
            bytes: usize::MAX,
            items: usize::MAX,
            ..BUDGET
        };
        assert_eq!(read(&write(&node).unwrap(), &mut ample), Ok(node));
    }
});
