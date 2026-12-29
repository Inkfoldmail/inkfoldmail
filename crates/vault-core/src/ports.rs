//! What stands behind an upload and a download. Card T20c puts the real door (T18a, with the proof of T22)
//! and the real store (T16c) there; the tests have fakes. Everything here is provisional.

use std::fmt;
use std::io::Read;

/// Provisional, like [`BlobId`]: no contract says yet where the ids live.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AccountId(pub [u8; 16]);

/// Made by the store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlobId(pub [u8; 16]);

/// A blob that is stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stored {
    pub blob: BlobId,
    pub size: u64,
}

pub trait Door {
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
/// [`Door::enter`] answered. Who may name an account to the real store (INV-11) is decided before card T20c.
pub trait Store {
    /// Takes the whole of `body`. It answers once the blob, its row and its charge are stored.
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

    /// Opens a blob of this account.
    ///
    /// # Errors
    /// [`Refusal::NoSuchBlob`] whether nobody has the blob or another account has it, or
    /// [`Refusal::StoreFailed`].
    fn open(&self, account: AccountId, blob: BlobId) -> Result<Box<dyn Read>, Refusal>;
}

/// Why there was no upload or download. It carries no id and no text from the input (INV-7). Card T20c gives
/// each its name on the wire.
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
