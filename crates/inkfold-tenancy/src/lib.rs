#![forbid(unsafe_code)]
//! `SQLite` databases for the vault (spec B5.5): open one with the settings of the spec, pool the
//! account databases, migrate one, copy one, read the version of an account's; and in [`system`] the first tables of the system database.
//! Its other tables and intents come with the rest of card T32c.
//!
//! Every call blocks. Nothing here logs or starts a thread, and only [`system`] knows a table of the
//! product other than `migration`. The interface is provisional, and no other crate uses it yet: INV-11 and
//! the pool are not reconciled (card T32, OP-5).

mod copy;
mod error;
mod migrate;
mod open;
mod pool;
pub mod system;
#[cfg(test)]
mod tests;

pub use copy::copy;
pub use error::{Error, Setting};
pub use migrate::{Migration, account_version, migrate, migrate_account};
pub use open::{create, open};
pub use pool::{AccountDbPool, IdleClosed, Lease};
