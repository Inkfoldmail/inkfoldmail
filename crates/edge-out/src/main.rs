#![forbid(unsafe_code)]
//! The `edge-out` binary (spec B4). Does nothing until its task card.

#[cfg_attr(not(test), expect(dead_code, reason = "card T24f signs with it"))]
mod dkim;
mod sandbox;

fn main() {}
