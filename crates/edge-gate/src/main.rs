#![forbid(unsafe_code)]
//! The `edge-gate` binary (spec B4, B5.11). Everything behind `gate::run` is built (card T39) and nothing
//! starts it yet: the process refuses to run until it can verify a signed configuration (INV-8).

use std::process::ExitCode;

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "nothing starts the gate before INV-8 is met")
)]
mod clock;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "nothing starts the gate before INV-8 is met")
)]
mod gate;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "nothing starts the gate before INV-8 is met")
)]
mod limits;
mod sandbox;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "nothing starts the gate before INV-8 is met")
)]
mod settings;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "nothing starts the gate before INV-8 is met")
)]
mod sni;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "nothing starts the gate before INV-8 is met")
)]
mod splice;
#[cfg(test)]
mod testing;

fn main() -> ExitCode {
    eprintln!("edge-gate: refusing to start: this version cannot read a signed configuration");
    ExitCode::FAILURE
}
