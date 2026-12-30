#![forbid(unsafe_code)]
//! The acceptance (card T17c): a vault in a process of its own, with [`inkfold_ingest::Links`], [`inkfold_ingest::Ingest`],
//! the real store and the real pool on a loopback port, and an edge in the test made of `Window` and the codec. TLS is a
//! stand-in that lets every connection in as the one edge.

// `cfg(test)` is always on here. Clippy allows `unwrap` in a helper only where it sees that.
#[cfg(test)]
mod child;
#[cfg(test)]
mod edge;
#[cfg(test)]
mod kills;
#[cfg(test)]
mod memory;
#[cfg(test)]
mod refusals;
#[cfg(test)]
mod vault;
