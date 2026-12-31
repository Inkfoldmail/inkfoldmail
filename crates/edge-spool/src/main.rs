#![forbid(unsafe_code)]
//! The `edge-spool` binary (spec B4, B5.3). The link to the vault (card T15d1) and the service that takes messages from
//! `edge-smtpd` (card T15g1) are built and nothing starts them yet: the process refuses to run until it can verify a
//! signed configuration (INV-8, card T15g4).

use std::process::ExitCode;

#[cfg_attr(not(test), expect(dead_code, reason = "card T15g4 starts the service"))]
mod attempts;
#[cfg_attr(not(test), expect(dead_code, reason = "card T15g4 starts the service"))]
mod link;
#[cfg_attr(not(test), expect(dead_code, reason = "card T15g4 starts the service"))]
mod port;
#[cfg_attr(not(test), expect(dead_code, reason = "card T15g4 starts the service"))]
mod receive;
mod sandbox;
// Here and not in `sandbox`, which `one_thread.rs` has too.
#[cfg(test)]
#[cfg(target_os = "linux")]
mod sandbox_tests;
#[cfg_attr(not(test), expect(dead_code, reason = "card T15g4 starts the service"))]
mod service;
#[cfg_attr(not(test), expect(dead_code, reason = "card T15g4 starts the service"))]
mod signer;
#[cfg_attr(not(test), expect(dead_code, reason = "card T15g4 starts the service"))]
mod socket;
#[cfg_attr(not(test), expect(dead_code, reason = "card T15g4 starts the service"))]
mod staging;
#[cfg_attr(not(test), expect(dead_code, reason = "card T15g4 starts the service"))]
mod stop;
#[cfg_attr(not(test), expect(dead_code, reason = "card T15g4 starts the service"))]
mod store;
#[cfg_attr(not(test), expect(dead_code, reason = "card T15g4 starts the service"))]
mod vault;

fn main() -> ExitCode {
    eprintln!("edge-spool: refusing to start: this version cannot read a signed configuration");
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_program_does_not_start() {
        assert_eq!(main(), ExitCode::FAILURE);
    }
}
