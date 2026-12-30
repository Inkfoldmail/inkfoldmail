#![forbid(unsafe_code)]
//! The `edge-keyd` binary (spec B4, B5.4): the one process of the edge that holds private keys (INV-2). It gives out
//! signatures, never a key. Its core (cards T13a, T13b1, T13c1 and T13e) is built and nothing starts it yet: the process
//! refuses to run until it can verify a signed configuration (INV-8, card T13b2).

use std::process::ExitCode;

#[cfg_attr(not(test), expect(dead_code, reason = "card T13b2 starts the daemon"))]
// Not in the file, where a macro makes the enum and lets no other attribute in.
#[expect(clippy::enum_variant_names, reason = "the names of the frames")]
mod callers;
#[cfg_attr(not(test), expect(dead_code, reason = "card T13b2 starts the daemon"))]
mod dkim;
#[cfg_attr(not(test), expect(dead_code, reason = "card T13b2 starts the daemon"))]
mod frames;
#[cfg_attr(not(test), expect(dead_code, reason = "card T13b2 starts the daemon"))]
mod key;
#[cfg_attr(not(test), expect(dead_code, reason = "card T13b2 starts the daemon"))]
mod limits;
#[cfg_attr(not(test), expect(dead_code, reason = "card T13b2 starts the daemon"))]
mod memory;
#[cfg_attr(not(test), expect(dead_code, reason = "card T13b2 starts the daemon"))]
mod refusals;
mod sandbox;
// Here and not in `sandbox`, which `one_thread.rs` has too.
#[cfg(test)]
#[cfg(target_os = "linux")]
mod sandbox_tests;
#[cfg_attr(not(test), expect(dead_code, reason = "card T13b2 starts the daemon"))]
mod serve;
#[cfg_attr(not(test), expect(dead_code, reason = "card T13b2 starts the daemon"))]
mod socket;
#[cfg_attr(not(test), expect(dead_code, reason = "card T13b2 starts the daemon"))]
mod unlock;

fn main() -> ExitCode {
    eprintln!("edge-keyd: refusing to start: this version cannot read a signed configuration");
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A unit test and not one that runs the program: the musl job picks the test programs of this package by name.
    #[test]
    fn the_program_does_not_start() {
        assert_eq!(main(), ExitCode::FAILURE);
    }
}
