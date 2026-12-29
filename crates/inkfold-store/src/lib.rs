#![forbid(unsafe_code)]
//! Account database schema, blobs, commit, shredding (spec B4). So far only the blob files (card T16a).
//!
//! No crate reaches blobs but through `MessageStore`, which card T16b adds: the blob store takes any account
//! without an `AuthContext`, so it is private to this crate (INV-11).

mod blobs;
mod budget;
mod disk;
mod error;
mod names;

pub use budget::Budget;
pub use error::StoreError;
pub use names::{AccountUuid, BlobId};
