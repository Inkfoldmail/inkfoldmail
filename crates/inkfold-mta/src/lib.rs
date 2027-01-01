#![forbid(unsafe_code)]
//! Outbound queue, MX, MTA-STS, DANE, limits (spec B4).
//!
//! So far three pure parts: [`tls_requirement`], the outbound TLS decision, and [`next_step`], the retry
//! schedule (card T23a), and [`queue`], the queue of one message (card T23c); and [`store`], the files of the
//! accepted messages (card T23d); and [`sts`], the reader of MTA-STS, pure too (card T23b1); and [`hosts`], the lookups
//! and the choice of host, with [`addresses`], which addresses may be connected to (card T23b3); and [`sts_cache`], the
//! MTA-STS policies held in memory, pure too (card T23b4a). The interface is provisional until T23b and T24 are written out.

pub mod addresses;
pub mod hosts;
pub mod queue;
mod schedule;
pub mod store;
pub mod sts;
pub mod sts_cache;
mod tls;

pub use schedule::{DelayNotice, Item, Step, next_step};
pub use tls::{TlsRequirement, TlsaRecords, tls_requirement};
