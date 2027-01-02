#![forbid(unsafe_code)]
//! A `KeyBundle` (spec B5.1, INV-16): its bytes and its signature ([`write()`], [`Reader`]), and the edge's decision
//! ([`check`]): may it seal to this account's keys now?
//!
//! Not reviewed by a cryptographer. For disposable test keys only (SCR-049).
//!
//! No type here derives `Debug` over an account id. The bare arrays stay printable until `inkfold-wire` has an id
//! type (T02): [`ValidBundle::account`] returns the bytes, and the caller must not print them.

use core::fmt;
use core::time::Duration;

pub mod device_list;
mod format;
pub mod pair;
#[cfg(test)]
mod tests;

pub use format::{BUDGET, Keys, MekPub, Reader, WriteError, write};

/// The furthest ahead that a bundle may expire: 90 days, a working value (SCR-004, part b, K7). [`check`] does not
/// compare it. Each daemon does, after `check`, and takes a bundle for too far ahead if
/// `expires.saturating_sub(now) > MOST_AHEAD`.
pub const MOST_AHEAD: Duration = Duration::from_hours(90 * 24);

/// An account's public identity key: an Ed25519 public key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AikPublic(pub [u8; 32]);

/// What the edge holds for one account.
pub struct Pinned {
    /// The account's UUID, in the order in which its text form shows the bytes.
    pub account: [u8; 16],
    /// The edge's own install, which the caller puts here. It is not part of a stored pin.
    pub install: [u8; 16],
    pub aik: AikPublic,
    /// `None` only if the edge never accepted a bundle for this account. A store that could not be read is
    /// **not** `None`: that would let an old bundle back in. The caller then does not call [`check`], and
    /// treats the recipient as one without a valid key.
    pub highest_version: Option<u64>,
}

/// What a reader may still use (INV-5). A reader takes what it uses out of both numbers.
///
/// [`check`] refuses more bytes than `bytes` by itself, without charging. The limit on `fields` rests on the
/// reader alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Budget {
    /// Bytes of input that may still be read.
    pub bytes: usize,
    /// Fields that may still be read, at all levels together.
    pub fields: usize,
}

/// What a bundle says.
pub struct Contents<K> {
    /// As in [`Pinned::account`].
    pub account: [u8; 16],
    /// The install that the bundle is for.
    pub install: [u8; 16],
    pub version: u64,
    /// Since the Unix epoch, in whole seconds in the signed bytes.
    pub expires: Duration,
    /// Everything else in the bundle. This crate does not look at it.
    pub keys: K,
}

mod sealed {
    pub trait Sealed {}
}

/// Reads a bundle and checks its signature.
///
/// Only this crate can implement it, and it has one implementation, [`Reader`]. A reader from outside could answer
/// `Ok` to anything, and [`ValidBundle`] would prove nothing.
pub trait ReadBundle: sealed::Sealed {
    /// They borrow from the bytes that were read.
    type Keys<'a>;

    /// Checks the signature under `aik`, and under no other key, over the bytes as received, before it returns
    /// any field.
    ///
    /// # Errors
    ///
    /// Any [`ReadError`]. Input that `budget` does not cover is [`ReadError::OverBudget`], never
    /// [`ReadError::Malformed`].
    fn read<'a>(
        &self,
        aik: &AikPublic,
        signed: &'a [u8],
        budget: &mut Budget,
    ) -> Result<Contents<Self::Keys<'a>>, ReadError>;
}

/// Why a reader returned nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadError {
    /// The key it was given did not sign the bytes.
    NotSigned,
    /// The bytes are not a bundle.
    Malformed,
    /// The [`Budget`] does not cover the bytes or the fields.
    OverBudget,
}

/// Why there is no key to seal to.
///
/// To a sender every one of them means the same, no valid key: `451 4.7.0` (B5.1). The reason is for the alert
/// to the vault. None carries an account, a key or a version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The edge has pinned no AIK for the account.
    NoPin,
    /// The edge has no bundle for the account.
    NoBundle,
    /// The pinned AIK did not sign the bundle.
    NotSigned,
    /// The bytes are not a bundle.
    Malformed,
    /// Reading the bundle takes more than the [`Budget`].
    OverBudget,
    /// The bundle names another account than the pin.
    WrongAccount,
    /// The bundle names another install than the edge's own.
    WrongInstall,
    /// The bundle is older than one that the edge accepted.
    LowerVersion,
    /// The bundle's `expires` is now or in the past.
    Expired,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoPin => "no identity key is pinned for the account",
            Self::NoBundle => "there is no key bundle for the account",
            Self::NotSigned => "the pinned identity key did not sign the key bundle",
            Self::Malformed => "the key bundle cannot be read",
            Self::OverBudget => "the key bundle is larger than the budget allows",
            Self::WrongAccount => "the key bundle is for another account",
            Self::WrongInstall => "the key bundle is for another install",
            Self::LowerVersion => "the key bundle is older than one accepted before",
            Self::Expired => "the key bundle has expired",
        })
    }
}

impl core::error::Error for Refusal {}

impl From<ReadError> for Refusal {
    fn from(error: ReadError) -> Self {
        match error {
            ReadError::NotSigned => Self::NotSigned,
            ReadError::Malformed => Self::Malformed,
            ReadError::OverBudget => Self::OverBudget,
        }
    }
}

/// A bundle that passed [`check`], which is the only way to get one.
///
/// So the pinned AIK signed it: [`check`] takes no reader but [`Reader`].
///
/// It was valid at the `now` of that call, and by the bundle's own `expires` only: an expiry inside the
/// certificate is not looked at (SCR-019 is open). Check again before sealing if time has passed.
pub struct ValidBundle<K>(Contents<K>);

impl<K> ValidBundle<K> {
    #[must_use]
    pub fn account(&self) -> &[u8; 16] {
        &self.0.account
    }

    /// For the caller to keep as the highest version of this account.
    #[must_use]
    pub fn version(&self) -> u64 {
        self.0.version
    }

    /// The signed expiry, since the Unix epoch. For the caller to compare with [`MOST_AHEAD`].
    #[must_use]
    pub fn expires(&self) -> Duration {
        self.0.expires
    }

    #[must_use]
    pub fn keys(&self) -> &K {
        &self.0.keys
    }
}

/// Decides whether the edge may seal to a bundle: `signed`, the bytes as received, against what the edge has
/// pinned for the account. `now` is the time since the Unix epoch.
///
/// A clock that could not be read is **not** `Duration::ZERO`: that would make every bundle unexpired. The caller
/// then does not call this function, and treats the recipient as one without a valid key.
///
/// A version equal to the highest is accepted: it is the bundle that the edge serves every day.
///
/// # Errors
///
/// The first [`Refusal`] that applies, in the order of that type, with one exception: more bytes than the budget
/// has are [`Refusal::OverBudget`] before the reader is called. The reader decides which of its three comes
/// first. It is not called without a pin or a bundle either.
pub fn check<'a, R: ReadBundle>(
    reader: &R,
    pinned: Option<&Pinned>,
    signed: Option<&'a [u8]>,
    now: Duration,
    budget: &mut Budget,
) -> Result<ValidBundle<R::Keys<'a>>, Refusal> {
    let pinned = pinned.ok_or(Refusal::NoPin)?;
    let signed = signed.ok_or(Refusal::NoBundle)?;
    let contents = signed_for(reader, pinned, signed, budget)?;
    if pinned
        .highest_version
        .is_some_and(|highest| contents.version < highest)
    {
        return Err(Refusal::LowerVersion);
    }
    if contents.expires <= now {
        return Err(Refusal::Expired);
    }
    Ok(ValidBundle(contents))
}

/// The version of a bundle that the edge holds, although it may have expired. It compares neither the version with
/// [`Pinned::highest_version`] nor the expiry, and takes no clock.
///
/// The number is a mark, so that no lower version replaces it. It is **never** leave to seal (INV-6): that comes from
/// [`check`] only.
///
/// # Errors
///
/// [`Refusal::NotSigned`], [`Refusal::Malformed`], [`Refusal::OverBudget`], [`Refusal::WrongAccount`] or
/// [`Refusal::WrongInstall`], as [`check`] would give it. To the caller each means that the held bundle is damaged.
pub fn held_version<R: ReadBundle>(
    reader: &R,
    pinned: &Pinned,
    signed: &[u8],
    budget: &mut Budget,
) -> Result<u64, Refusal> {
    Ok(signed_for(reader, pinned, signed, budget)?.version)
}

/// Lines 1 to 13 of SCR-049: the budget, the reader with the pinned key, the account and the install.
fn signed_for<'a, R: ReadBundle>(
    reader: &R,
    pinned: &Pinned,
    signed: &'a [u8],
    budget: &mut Budget,
) -> Result<Contents<R::Keys<'a>>, Refusal> {
    if signed.len() > budget.bytes {
        return Err(Refusal::OverBudget);
    }
    let contents = reader.read(&pinned.aik, signed, budget)?;
    if contents.account != pinned.account {
        return Err(Refusal::WrongAccount);
    }
    if contents.install != pinned.install {
        return Err(Refusal::WrongInstall);
    }
    Ok(contents)
}
