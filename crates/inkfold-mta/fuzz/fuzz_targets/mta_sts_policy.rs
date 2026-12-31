#![forbid(unsafe_code)]
#![no_main]
//! Any bytes as the body of `mta-sts.txt`. A policy that is read keeps its bounds, and is asked about a host that the
//! input names.

use inkfold_mta::sts::{Budget, PolicyError, read_policy};
use libfuzzer_sys::fuzz_target;

/// Too little for the longest input, so that the end of a budget is reached too.
const BUDGET: usize = 4_000;

fuzz_target!(|input: &[u8]| {
    let read = read_policy(input, &mut Budget::new(BUDGET));
    assert_eq!(
        matches!(read, Err(PolicyError::OverBudget)),
        input.len() > BUDGET
    );
    let Ok(policy) = read else { return };
    assert!(policy.max_age() <= 31_557_600);
    // The last word of the body, which in a policy is often a pattern.
    let text = String::from_utf8_lossy(input);
    let host = text
        .split_ascii_whitespace()
        .next_back()
        .unwrap_or_default();
    let allowed = policy.allows(host);
    assert_eq!(allowed, policy.allows(&host.to_ascii_uppercase()));
});
