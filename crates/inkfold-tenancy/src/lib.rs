#![forbid(unsafe_code)]
//! `SQLite` databases for the vault (spec B5.5): open one with the settings of the spec, pool the
//! account databases, migrate one, copy one, read the version of an account's; and in [`system`] the system database,
//! with its intents and its audit chain.
//!
//! Every call blocks. Nothing here logs or starts a thread, and only [`system`] knows a table of the
//! product other than `migration`. The interface is provisional: INV-11 and the pool are not reconciled
//! (card T32, OP-5).
//!
//! **Who may call [`open_database`], [`create_database`] and [`copy()`]** (ruled by the CTO in card T16, "T16b4"):
//! outside this crate only the code that builds the pool's implementation, the making of an account, and a
//! backup or `fsck`; and `inkfold-authsvc`, which owns `auth.db` (SCR-062). No account-scoped code calls them,
//! and nothing in `inkfold-store`, `inkfold-ingest` or `inkfold-jmap`. A later owner of a file is added by its
//! own card. `xtask/layers.txt` names the crates that may use the first two and [`migrate()`], and holds
//! [`system::SystemDb`] to `vault-core`. [`copy()`] needs a connection, and only the first two give one to a
//! crate without the pool.

mod copy;
mod error;
mod migrate;
mod open;
mod pool;
pub mod system;
#[cfg(test)]
mod tests;
mod upgrade;

pub use copy::copy;
pub use error::{Error, Setting};
pub use migrate::{Migration, account_version, migrate, migrate_account};
pub use open::{create_database, open_database};
pub use pool::{AccountDbPool, IdleClosed, Lease};
pub use upgrade::{UpgradeError, Upgraded, remove_old_sets, upgrade_all};
