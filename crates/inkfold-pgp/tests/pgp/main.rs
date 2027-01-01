#![forbid(unsafe_code)]
//! Tests of the public interface. Keys and foreign messages are made with the library directly.
//!
//! `cfg(test)` is always on here. Clippy allows `unwrap` in helpers only where it sees that.

#[cfg(test)]
mod keys;
#[cfg(test)]
mod known_answer;
#[cfg(test)]
mod logging;
#[cfg(test)]
mod memory;
#[cfg(test)]
mod padding;
#[cfg(test)]
mod properties;
#[cfg(test)]
mod refusals;
#[cfg(test)]
mod round_trip;
#[cfg(test)]
mod support;
#[cfg(test)]
mod sweep;
