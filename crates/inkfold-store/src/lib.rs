#![forbid(unsafe_code)]
//! Account database schema, blobs, commit, shredding (spec B4). So far the blob files (card T16a),
//! the file of the account database (card T16b1), the insert of a delivery (card T16b2), and the making of an
//! account, its sweep and its limit (card T16b3).
//!
//! No crate reaches blobs but through `MessageStore`, which card T16b adds: the blob store takes any account
//! without an `AuthContext`, so it is private to this crate (INV-11).

mod blobs;
mod budget;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the callers come with card T16b5")
)]
mod database;
mod disk;
mod error;
mod names;

pub use budget::Budget;
pub use error::StoreError;
pub use names::{AccountUuid, BlobId};
