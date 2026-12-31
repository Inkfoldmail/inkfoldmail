#![forbid(unsafe_code)]
//! Outbound queue, MX, MTA-STS, DANE, limits (spec B4).
//!
//! So far three pure parts: [`tls_requirement`], the outbound TLS decision, and [`next_step`], the retry
//! schedule (card T23a), and [`queue`], the queue of one message (card T23c); and [`store`], the files of the
//! accepted messages (card T23d); and [`sts`], the reader of MTA-STS, pure too (card T23b1). The interface is provisional until T23b and T24 are written out.

pub mod queue;
mod schedule;
pub mod store;
pub mod sts;
mod tls;

pub use schedule::{DelayNotice, Item, Step, next_step};
pub use tls::{TlsRequirement, TlsaRecords, tls_requirement};
