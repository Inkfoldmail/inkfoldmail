#![forbid(unsafe_code)]
//! The `edge-smtpd` binary (spec B4, B5.1). The SMTP session is built (card T12a) and nothing starts it
//! yet: the process refuses to run until it can verify a signed configuration (INV-8, card T12c).

use std::process::ExitCode;

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "card T12c starts the first session")
)]
mod admission;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "card T12c starts the first session")
)]
mod envelope;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "card T12c starts the first session")
)]
mod order;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "card T12c starts the first session")
)]
mod ports;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "card T12c starts the first session")
)]
mod reply;
mod sandbox;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "card T12c starts the first session")
)]
mod session;

fn main() -> ExitCode {
    eprintln!("edge-smtpd: refusing to start: this version cannot read a signed configuration");
    ExitCode::FAILURE
}
