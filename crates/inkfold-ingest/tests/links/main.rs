#![forbid(unsafe_code)]
//! The start of a link, and the newest link (card T17b4), against hand-written edges, on tokio's paused clock. TLS is a
//! stand-in that waits and names an edge, and the store one that works on real threads and says nothing on storage.
//!
//! A paused clock does not see those threads, so a test waits for one with [`tools::patiently`], as those of T17b3 do.

#[cfg(test)]
mod hanging;
#[cfg(test)]
mod newest;
#[cfg(test)]
mod own;
#[cfg(test)]
mod starts;
#[cfg(test)]
mod tools;
