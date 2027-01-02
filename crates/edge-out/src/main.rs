#![forbid(unsafe_code)]
//! The `edge-out` binary (spec B4). It has no function until its task card, so it says so and fails.

use std::process::ExitCode;

#[cfg_attr(not(test), expect(dead_code, reason = "card T24f2b serves with it"))]
mod accept;
#[cfg_attr(not(test), expect(dead_code, reason = "card T24f2b sends with it"))]
mod attempt;
#[cfg_attr(not(test), expect(dead_code, reason = "card T24f sends with it"))]
mod client;
#[cfg_attr(not(test), expect(dead_code, reason = "card T24f2 sends with it"))]
mod connect;
#[cfg_attr(not(test), expect(dead_code, reason = "card T24f signs with it"))]
mod dkim;
#[cfg_attr(not(test), expect(dead_code, reason = "card T24f2 sends with it"))]
mod fetch;
#[cfg_attr(not(test), expect(dead_code, reason = "card T24f2 sends with it"))]
mod outcome;
#[cfg(test)]
mod report;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "card T24f2b owns the running caller")
)]
mod report_queue;
mod sandbox;
#[cfg_attr(not(test), expect(dead_code, reason = "card T24f2b serves with it"))]
mod service;
#[cfg_attr(not(test), expect(dead_code, reason = "card T24f2b serves with it"))]
mod spool;
#[cfg_attr(not(test), expect(dead_code, reason = "card T24f2 sends with it"))]
mod tls;

fn main() -> ExitCode {
    eprintln!("edge-out: refusing to start: this version has nothing to serve");
    ExitCode::FAILURE
}
