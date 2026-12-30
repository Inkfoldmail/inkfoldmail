#![forbid(unsafe_code)]
//! The `edge-out` binary (spec B4). It has no function until its task card, so it says so and fails.

use std::process::ExitCode;

#[cfg_attr(not(test), expect(dead_code, reason = "card T24f sends with it"))]
mod client;
#[cfg_attr(not(test), expect(dead_code, reason = "card T24f signs with it"))]
mod dkim;
mod sandbox;

fn main() -> ExitCode {
    eprintln!("edge-out: refusing to start: this version has nothing to serve");
    ExitCode::FAILURE
}
