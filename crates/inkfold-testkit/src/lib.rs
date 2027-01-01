#![forbid(unsafe_code)]
//! Stand-ins for tests; a dev-dependency only (spec B4). So far a clock and DNS (card T07a1), a
//! certificate for a disposable key (card T15b1), and a whole test install on the real paths (card T31a1).
//!
//! Every fake is a handle: a clone sees the same state. None sleeps, reads the real clock or opens a socket. [`install`]
//! is no fake: it runs programs, and only on a machine that is thrown away.
//! The crate depends on no other crate of ours (its tests do), so the crate under test connects a fake to its own trait.

mod certificate;
mod clock;
mod dns;
#[cfg(unix)]
pub mod install;

pub use certificate::{Signed, certificate, signed_certificate};
pub use clock::FakeClock;
pub use dns::{Answer, FakeDns, Question, Record, Records, reverse};
