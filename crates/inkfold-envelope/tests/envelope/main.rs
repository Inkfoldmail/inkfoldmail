#![forbid(unsafe_code)]
//! The sealed envelope, seen through the public interface only.
//!
//! `cfg(test)` is always on here. Clippy allows `unwrap` in helpers only where it sees that.

#[cfg(test)]
mod bucket;
#[cfg(test)]
mod plaintext;
#[cfg(test)]
mod properties;
#[cfg(test)]
mod refusals;
#[cfg(test)]
mod seal;
#[cfg(test)]
mod seeds;
#[cfg(test)]
mod support;
