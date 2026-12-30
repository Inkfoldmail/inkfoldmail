#![forbid(unsafe_code)]
//! The `vault-core` binary (spec B4). The order and the limits of an upload, a download (card T20a), the HTTP
//! connection with its refusals (card T20c1), its bodies in memory (card T20c2) and its uploads and downloads
//! (card T20c3), what is said on the WebSocket (card T20b), and the row of a submission (card T25b1) are built, and
//! nothing calls them yet: the process refuses to run until it can verify a signed configuration (INV-8).

use std::process::ExitCode;

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "card T20c4 has the socket that calls it")
)]
mod conversation;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "card T20d starts what calls it")
)]
mod download;
#[cfg(test)]
mod fakes;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "card T20d starts the listener, behind the TLS of T20c5"
    )
)]
mod http;
#[cfg_attr(not(test), expect(dead_code, reason = "card T37f calls it"))]
mod links;
#[cfg_attr(not(test), expect(dead_code, reason = "card T25c has the sender"))]
mod outbox;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "uploads and the API take their places here")
)]
mod places;
#[cfg_attr(not(test), expect(dead_code, reason = "card T16c has the real store"))]
mod ports;
mod sandbox;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "card T20d starts what calls it")
)]
mod upload;
#[cfg_attr(not(test), expect(dead_code, reason = "card T20d3 calls it"))]
mod upload_store;

fn main() -> ExitCode {
    eprintln!("vault-core: refusing to start: this version cannot read a signed configuration");
    ExitCode::FAILURE
}
