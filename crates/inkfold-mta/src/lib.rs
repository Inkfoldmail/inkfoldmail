#![forbid(unsafe_code)]
//! Outbound queue, MX, MTA-STS, DANE, limits (spec B4).
//!
//! So far pure functions only: [`tls_requirement`], the outbound TLS decision, and [`next_step`], the retry
//! schedule (card T23a), and [`queue`], the queue of one message (card T23c). The interface is provisional
//! until T23b and T24 are written out.

pub mod queue;
mod schedule;
mod tls;

pub use schedule::{DelayNotice, Item, Step, next_step};
pub use tls::{TlsRequirement, TlsaRecords, tls_requirement};
