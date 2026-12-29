#![forbid(unsafe_code)]
//! `SQLite` databases for the vault (spec B5.5): open one with the settings of the spec, pool the
//! account databases, migrate one, copy one. The system database and intents come with cards T32b and
//! T32c.
//!
//! Every call blocks. Nothing here logs, starts a thread, or knows a table of the product but
//! `migration`. The interface is provisional, and no other crate uses it yet: INV-11 and the pool are not
//! reconciled (card T32, OP-5).

mod copy;
mod error;
mod migrate;
mod open;
mod pool;
#[cfg(test)]
mod tests;

pub use copy::copy;
pub use error::{Error, Setting};
pub use migrate::{Migration, migrate};
pub use open::{create, open};
pub use pool::{AccountDbPool, IdleClosed, Lease};
/// The connection that [`open`], [`create`] and a [`Lease`] give.
pub use rusqlite::Connection;
