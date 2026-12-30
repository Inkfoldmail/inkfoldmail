#![forbid(unsafe_code)]
//! The `edge-public` binary (spec B4). It has no function until its task card, so it says so and fails.

use std::process::ExitCode;

mod sandbox;

fn main() -> ExitCode {
    eprintln!("edge-public: refusing to start: this version has nothing to serve");
    ExitCode::FAILURE
}
