#![forbid(unsafe_code)]
//! Stand-ins for tests; a dev-dependency only (spec B4). So far a clock and DNS (card T07a1), and a
//! certificate for a disposable key (card T15b1).
//!
//! Every fake is a handle: a clone sees the same state. None sleeps, reads the real clock or opens a socket.
//! The crate depends on no other crate of ours, so the crate under test connects a fake to its own trait.

mod certificate;
mod clock;
mod dns;

pub use certificate::certificate;
pub use clock::FakeClock;
pub use dns::{Answer, FakeDns, Question, Record, Records, reverse};
