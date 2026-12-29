//! What stands behind an upload and a download. The door is in `http/transfer.rs`; T16c has the real store, and the
//! tests have a fake one. Everything here is provisional.

use std::fmt;
use std::io::Read;

pub use inkfold_wire::{AccountId, BlobId};

/// A blob that is stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stored {
    pub blob: BlobId,
    pub size: u64,
}

/// The length of a blob, and its bytes.
pub type Opened = (u64, Box<dyn Read + Send>);

pub trait Door: Send + Sync {
    /// The account that this caller may use, given the one that the request names.
    ///
    /// # Errors
    /// [`Refusal::NoDevice`] or [`Refusal::NotYourAccount`]. The second must not depend on whether the named
    /// account exists, or a caller learns which accounts there are (INV-7, INV-11).
    fn enter(&self, named: AccountId) -> Result<AccountId, Refusal>;
}

/// The blobs of every account.
///
/// **The bare account id is provisional.** It proves nothing about who asks, so the callers pass only what
/// [`Door::enter`] answered. Who may name an account to the real store (INV-11) is settled with card T16c.
pub trait Store: Send + Sync + 'static {
    /// Takes the whole of `body`. It answers once the blob, its row and its charge are stored.
    ///
    /// **It commits only after a read into a buffer that is not empty has given 0.** Until then the right to upload can
    /// still end (SCR-060, row 14), and a body that is shorter than declared looks like one that has not come yet. A
    /// read into an empty buffer can give 0 at any time, and says nothing.
    ///
    /// `most` is the limit of this crate, the same for every upload, and not the declared length: the first
    /// byte above it is [`Refusal::TooLarge`].
    ///
    /// If `body` fails, also after its last byte, the answer is [`Refusal::BodyFailed`] and never an id, and
    /// the store keeps nothing. That is best effort: what it cannot remove at once, its sweep removes.
    /// A body must not fail with [`Interrupted`](std::io::ErrorKind::Interrupted): the store reads on after
    /// that kind, without end if it comes each time.
    ///
    /// # Errors
    /// Any refusal but those of the door, [`Refusal::TooManyUploads`] and [`Refusal::NoSuchBlob`].
    fn put(&self, account: AccountId, body: &mut dyn Read, most: u64) -> Result<Stored, Refusal>;

    /// Opens a blob of this account that a row of `email` names, and gives its length with it. **No other blob:** an
    /// upload that no email names, the caller's own too, and the blob of a submission are no such blob (SCR-060,
    /// decision 1).
    ///
    /// # Errors
    /// [`Refusal::NoSuchBlob`] whether nobody has the blob, another account has it or no email names it, or
    /// [`Refusal::StoreFailed`].
    fn open(&self, account: AccountId, blob: BlobId) -> Result<Opened, Refusal>;
}

/// Why there was no upload or download. It carries no id and no text from the input (INV-7). Its name
/// on the wire is in `http/transfer.rs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The caller is no registered device.
    NoDevice,
    NotYourAccount,
    TooLarge,
    TooManyUploads,
    OverQuota,
    /// The disk is full.
    NoSpace,
    NoSuchBlob,
    /// The reader of the body failed, not the store.
    BodyFailed,
    StoreFailed,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoDevice => "no registered device",
            Self::NotYourAccount => "not the caller's account",
            Self::TooLarge => "too large",
            Self::TooManyUploads => "too many uploads",
            Self::OverQuota => "over the quota",
            Self::NoSpace => "no space left",
            Self::NoSuchBlob => "no such blob",
            Self::BodyFailed => "the body failed",
            Self::StoreFailed => "the store failed",
        })
    }
}

impl std::error::Error for Refusal {}
