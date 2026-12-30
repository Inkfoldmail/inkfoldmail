#![forbid(unsafe_code)]
//! The `inkfoldmail-admin` binary (spec B4). It has no function until its task card, so it says so and fails.

use std::process::ExitCode;

mod sandbox;

fn main() -> ExitCode {
    eprintln!("inkfoldmail-admin: refusing to start: this version has no command");
    ExitCode::FAILURE
}
