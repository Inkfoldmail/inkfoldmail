#![forbid(unsafe_code)]
//! The sending rules, seen through the public interface only. No test sleeps or reads a clock.

mod backoff;
mod link;
mod window;

use core::time::Duration;

use inkfold_evp::Key;

/// Record `n`. Neighbours differ in one half of the key only: 0 and 1 share the delivery id, 1 and 2 the
/// account.
fn key(n: u8) -> Key {
    Key {
        delivery_id: [n / 2; 16],
        account: [n.div_ceil(2); 16],
    }
}

fn s(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}
