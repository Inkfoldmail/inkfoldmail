#![forbid(unsafe_code)]
#![no_main]
//! Any bytes: the guard returns, stays within its budget, and accepts nothing beyond the limits.
//!
//! The first six bytes of the input choose the limits, so that small inputs reach every one of them.

use inkfold_mime_guard::{Budget, Limits, Refusal, check};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let Some((&[mode, line, fields, depth, parts, names], message)) = input.split_first_chunk()
    else {
        return;
    };
    let limits = if mode % 2 == 0 {
        Limits::default()
    } else {
        Limits {
            message_bytes: 4_096,
            header_line_bytes: usize::from(line),
            header_fields: usize::from(fields % 16),
            depth: usize::from(depth % 12),
            parts: usize::from(parts % 32),
            name_bytes: usize::from(names),
            decoding_bytes: if mode & 2 == 0 {
                Limits::default().decoding_bytes
            } else {
                usize::from(names) << 12
            },
        }
    };
    let mut budget = Budget::for_limits(&limits);
    let outcome = check(message, &limits, &mut budget);
    let used = budget.used();

    // The budget for the limits is enough, and the library's answer is always one connected tree.
    assert!(!matches!(
        outcome,
        Err(Refusal::BudgetSpent(_) | Refusal::StructureUnreadable)
    ));
    // What was used is enough for the same answer, and one step less is not enough to accept.
    assert_eq!(check(message, &limits, &mut Budget::new(used)), outcome);
    if let Ok(found) = outcome {
        assert!(message.len() <= limits.message_bytes);
        assert!(found.depth <= limits.depth && found.parts <= limits.parts);
        assert!(!found.leaves.is_empty() && found.leaves.len() <= found.parts);
        let mut short = used;
        short.steps -= 1;
        let refused = check(message, &limits, &mut Budget::new(short));
        assert!(matches!(refused, Err(Refusal::BudgetSpent(_))));
    }
});
