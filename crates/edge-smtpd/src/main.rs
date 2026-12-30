#![forbid(unsafe_code)]
//! The `edge-smtpd` binary (spec B4, B5.1). The SMTP session (card T12a) and its listener (card T12c1)
//! are built and nothing starts them yet: the process refuses to run until it can verify a signed configuration (INV-8, card T12c).

use std::process::ExitCode;

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "card T12c starts the first session")
)]
mod admission;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "card T12c puts the checks into a session")
)]
mod authentication;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "card T12c4 calls the classifier in a session")
)]
mod classifier;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "card T12c starts the first session")
)]
mod envelope;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "card T12c4e hands a message over in a session")
)]
mod handover;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "card T12c starts the first session")
)]
mod listener;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "card T12c4 calls the guard in a session")
)]
mod mime;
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
