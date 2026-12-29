#![forbid(unsafe_code)]
//! The `edge-spool` binary (spec B4). It drives one connection to the vault (card T15d1), and nothing starts
//! that yet: `main` opens no link before it can verify a signed configuration (INV-8).

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "a later part of card T15 opens the link")
)]
mod attempts;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "a later part of card T15 opens the link")
)]
mod link;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the card of the service starts the listener")
)]
mod receive;
mod sandbox;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the card of the service starts the listener")
)]
mod stop;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the card of the service starts the listener")
)]
mod store;

fn main() {}
