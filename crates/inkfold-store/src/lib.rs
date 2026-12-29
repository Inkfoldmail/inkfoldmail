#![forbid(unsafe_code)]
//! Account database schema, blobs, commit, shredding (spec B4). So far only the blob files (card T16a).
//!
//! [`BlobStore`] takes any account without an `AuthContext`, so no other crate may use it: the account
//! handle of card T16b will be the only way in (INV-11).

mod blobs;
mod budget;
mod disk;
mod error;
mod names;

pub use blobs::{BlobStore, FsBlobStore, Swept};
pub use budget::Budget;
pub use error::StoreError;
pub use names::{AccountUuid, BlobId};
