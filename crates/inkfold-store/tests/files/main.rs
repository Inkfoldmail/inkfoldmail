#![forbid(unsafe_code)]
//! The store on a real directory, through its public interface.
//!
//! `cfg(test)` is always on here. Clippy allows `unwrap` in helpers only where it sees that.

#[cfg(test)]
mod blobs;
