#![forbid(unsafe_code)]
#![no_main]
//! Any bytes as the arguments of each method of `HANDLERS` that changes something, every `/set` among them, as
//! far as `Ready`, which is dropped: nothing is asked of a store. It never panics.

use inkfold_jmap::HANDLERS;
use inkfold_wire::{Arguments, Budget, read};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    for (method, handler) in HANDLERS {
        if !method.changes_state() {
            continue;
        }
        let mut budget = Budget {
            bytes: 1 << 16,
            items: 1 << 12,
            depth: 16,
        };
        // `Arguments` has no copy: it is read once for each method.
        let Ok(arguments) = read::<Arguments>(input, &mut budget) else {
            return;
        };
        drop(handler(arguments));
    }
});
