#![forbid(unsafe_code)]
//! Outbound queue, MX, MTA-STS, DANE, limits (spec B4).
//!
//! So far two pure functions (card T23a): [`tls_requirement`], the outbound TLS decision, and
//! [`next_step`], the retry schedule. The interface is provisional until T23b and T24 are written out.

mod schedule;
mod tls;

pub use schedule::{DelayNotice, Item, Step, next_step};
pub use tls::{TlsRequirement, TlsaRecords, tls_requirement};
