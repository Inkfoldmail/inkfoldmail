#![forbid(unsafe_code)]
//! The `inkfold-relay` binary (spec B4). It has no function until its task card, so it says so and fails.

use std::process::ExitCode;

mod sandbox;

fn main() -> ExitCode {
    eprintln!("inkfold-relay: refusing to start: this version has nothing to serve");
    ExitCode::FAILURE
}
