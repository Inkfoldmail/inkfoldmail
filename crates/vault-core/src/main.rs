#![forbid(unsafe_code)]
//! The `vault-core` binary (spec B4). The order and the limits of an upload, and a download, are built (card
//! T20a) and nothing calls them yet: the process refuses to run until it can verify a signed configuration
//! (INV-8).

use std::process::ExitCode;

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "card T20c serves the first download")
)]
mod download;
#[cfg(test)]
mod fakes;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "card T20c puts the real door and store behind it")
)]
mod ports;
mod sandbox;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "card T20c serves the first upload")
)]
mod upload;

fn main() -> ExitCode {
    eprintln!("vault-core: refusing to start: this version cannot read a signed configuration");
    ExitCode::FAILURE
}
