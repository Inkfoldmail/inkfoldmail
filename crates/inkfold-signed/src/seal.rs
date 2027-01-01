//! The edge seal (spec B5.2 step 7, SCR-089): its hash as a stream, the 104 bytes that are signed, the signature, the
//! list of public keys and the check. Nobody else writes these bytes.
//!
//! Not reviewed by a cryptographer. For disposable test keys only.
//!
//! The hash takes the ciphertext before the envelope. The spool file and the frames have them the other way round.

use core::fmt;
use core::num::NonZeroU32;

use blake3::Hasher;

use crate::ed25519::{self, SIGNATURE_LEN, SigningKey};
use crate::fields::{self, Budget, Value};
use crate::labels::{EDGE_SEAL, EDGE_SEAL_SIG};

#[cfg(test)]
mod tests;

/// The length of the hash of a seal.
pub const DIGEST_LEN: usize = 32;

/// The most public keys that a list holds (SCR-089, decision 3).
pub const MAX_KEYS: usize = 32;

/// Why there is no digest, no list of keys, or why a seal does not count. None carries data (INV-7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The [`Budget`] does not cover a part.
    OverBudget,
    /// The ciphertext is longer or shorter than its stated length.
    WrongLength,
    /// The list has more than [`MAX_KEYS`] keys.
    TooManyKeys,
    /// The list has a key for epoch 0.
    EpochZero,
    /// The epochs of the list do not ascend, or one is there twice.
    NotAscending,
    /// The list has one public key under two epochs.
    KeyTwice,
    /// The list has no key for the epoch of the seal.
    UnknownEpoch,
    /// The key of the epoch did not sign this digest for this install and epoch.
    BadSignature,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::OverBudget => "the record is larger than the budget allows",
            Self::WrongLength => "the ciphertext does not have its stated length",
            Self::TooManyKeys => "the list of seal keys is too long",
            Self::EpochZero => "a seal key has the epoch 0",
            Self::NotAscending => "the epochs of the seal keys do not ascend",
            Self::KeyTwice => "a seal key stands under two epochs",
            Self::UnknownEpoch => "no seal key is known for the epoch",
            Self::BadSignature => "the seal key did not sign this record",
        })
    }
}

impl core::error::Error for Refusal {}

/// The hash of a seal while the ciphertext (`seipd`) comes in, in pieces of any size.
///
/// The budget is the caller's. The length of each part is taken out of its `bytes` before a byte of the part is
/// hashed; its `fields` are not used.
pub struct SealHash<'b> {
    hasher: Hasher,
    /// What is still missing of the ciphertext. `None` after a refusal, and then there is never a digest.
    left: Option<u64>,
    budget: &'b mut Budget,
}

/// The two parts behind the ciphertext, by name, because two slices side by side can be swapped.
#[derive(Clone, Copy)]
pub struct AfterSeipd<'a> {
    pub envelope: &'a [u8],
    pub routing: &'a [u8],
}

impl<'b> SealHash<'b> {
    /// Takes the whole `pkesk` and the length that the ciphertext will have.
    ///
    /// # Errors
    ///
    /// [`Refusal::OverBudget`] if the budget does not cover both.
    pub fn start(pkesk: &[u8], seipd_len: u64, budget: &'b mut Budget) -> Result<Self, Refusal> {
        let mut hasher = Hasher::new_derive_key(EDGE_SEAL);
        part(&mut hasher, budget, pkesk)?;
        charge(budget, seipd_len)?;
        hasher.update(&seipd_len.to_be_bytes());
        Ok(Self {
            hasher,
            left: Some(seipd_len),
            budget,
        })
    }

    /// The next piece of the ciphertext. It may be empty.
    ///
    /// # Errors
    ///
    /// [`Refusal::WrongLength`] if there is more than the stated length, and for every piece after that.
    pub fn seipd(&mut self, piece: &[u8]) -> Result<(), Refusal> {
        self.left = self
            .left
            .and_then(|left| left.checked_sub(piece.len() as u64));
        if self.left.is_none() {
            return Err(Refusal::WrongLength);
        }
        self.hasher.update(piece);
        Ok(())
    }

    /// The digest. `epoch` is what the row holds, or what the configuration says for a new seal.
    ///
    /// # Errors
    ///
    /// [`Refusal::WrongLength`] if a piece was refused or the ciphertext is not complete, then
    /// [`Refusal::OverBudget`].
    pub fn finish(
        mut self,
        after: AfterSeipd<'_>,
        epoch: u32,
    ) -> Result<[u8; DIGEST_LEN], Refusal> {
        if self.left != Some(0) {
            return Err(Refusal::WrongLength);
        }
        part(&mut self.hasher, self.budget, after.envelope)?;
        part(&mut self.hasher, self.budget, after.routing)?;
        self.hasher.update(&epoch.to_be_bytes());
        Ok(*self.hasher.finalize().as_bytes())
    }
}

/// `LP(bytes)` into the hash.
fn part(hasher: &mut Hasher, budget: &mut Budget, bytes: &[u8]) -> Result<(), Refusal> {
    let length = bytes.len() as u64;
    charge(budget, length)?;
    hasher.update(&length.to_be_bytes()).update(bytes);
    Ok(())
}

/// Takes `length` out of the budget. A length that no `usize` holds is above every budget.
fn charge(budget: &mut Budget, length: u64) -> Result<(), Refusal> {
    budget.bytes = usize::try_from(length)
        .ok()
        .and_then(|length| budget.bytes.checked_sub(length))
        .ok_or(Refusal::OverBudget)?;
    Ok(())
}

/// The 104 bytes that are signed.
fn signed_bytes(install_id: &[u8; 16], epoch: u32, digest: &[u8; DIGEST_LEN]) -> Vec<u8> {
    let mut out = Vec::new();
    fields::write(
        EDGE_SEAL_SIG,
        &[
            Value::Id(install_id),
            Value::U32(epoch),
            Value::Bytes(digest),
        ],
        &mut out,
    );
    out
}

/// Signs a digest for one install and one epoch.
///
/// # Errors
///
/// None in practice: [`ed25519::Refusal::WrongLabel`] is passed on, and the bytes made here start with the label.
pub fn sign(
    key: &SigningKey,
    install_id: &[u8; 16],
    epoch: NonZeroU32,
    digest: &[u8; DIGEST_LEN],
) -> Result<[u8; SIGNATURE_LEN], ed25519::Refusal> {
    let message = signed_bytes(install_id, epoch.get(), digest);
    ed25519::sign(EDGE_SEAL_SIG, key, &message)
}

/// The public seal keys of an install, one for each epoch, ascending. The last one is the current one.
#[derive(Clone, PartialEq, Eq)]
pub struct SealKeys(Vec<(NonZeroU32, [u8; 32])>);

impl SealKeys {
    /// A list from pairs of an epoch and its public key. It may be empty.
    ///
    /// # Errors
    ///
    /// [`Refusal::TooManyKeys`] first. Then, for the first pair that breaks a rule, [`Refusal::EpochZero`],
    /// [`Refusal::NotAscending`] or [`Refusal::KeyTwice`].
    pub fn new(pairs: &[(u32, [u8; 32])]) -> Result<Self, Refusal> {
        if pairs.len() > MAX_KEYS {
            return Err(Refusal::TooManyKeys);
        }
        let mut keys: Vec<(NonZeroU32, [u8; 32])> = Vec::with_capacity(pairs.len());
        for (epoch, key) in pairs {
            let epoch = NonZeroU32::new(*epoch).ok_or(Refusal::EpochZero)?;
            if keys.last().is_some_and(|(before, _)| *before >= epoch) {
                return Err(Refusal::NotAscending);
            }
            if keys.iter().any(|(_, other)| other == key) {
                return Err(Refusal::KeyTwice);
            }
            keys.push((epoch, *key));
        }
        Ok(Self(keys))
    }

    /// The epoch and the public key that sign now. `None` if the list is empty.
    #[must_use]
    pub fn current(&self) -> Option<(NonZeroU32, &[u8; 32])> {
        self.0.last().map(|(epoch, key)| (*epoch, key))
    }

    /// The public key of every entry, in the order of the list.
    pub fn public_keys(&self) -> impl Iterator<Item = &[u8; 32]> {
        self.0.iter().map(|(_, key)| key)
    }

    pub(crate) fn of_epoch(&self, epoch: u32) -> Option<&[u8; 32]> {
        self.0
            .iter()
            .find(|(known, _)| known.get() == epoch)
            .map(|(_, key)| key)
    }
}

/// The epochs and their number. A log does not need the keys.
impl fmt::Debug for SealKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let epochs: Vec<_> = self.0.iter().map(|(epoch, _)| epoch).collect();
        f.debug_struct("SealKeys")
            .field("count", &epochs.len())
            .field("epochs", &epochs)
            .finish()
    }
}

/// Checks strictly that the edge of this install sealed this digest in this epoch.
///
/// `epoch` is the stored `seal_epoch` of the row, and `install_id` comes from the checker's own configuration. Neither
/// is taken from the record.
///
/// **This is not the whole check.** A rightly sealed record that was copied into another account's row, or under
/// another delivery id, passes here. The caller compares the account and the delivery id in `routing` with the row
/// afterwards, and refuses the record as `OtherRecord` (SCR-089, "Order of refusals", 3).
///
/// Every epoch in the list counts, so a seal made with a stolen old key passes too (O-24).
///
/// # Errors
///
/// [`Refusal::UnknownEpoch`] before the signature is looked at, then [`Refusal::BadSignature`].
pub fn check(
    keys: &SealKeys,
    install_id: &[u8; 16],
    epoch: u32,
    digest: &[u8; DIGEST_LEN],
    edge_sig: &[u8; SIGNATURE_LEN],
) -> Result<(), Refusal> {
    let public = keys.of_epoch(epoch).ok_or(Refusal::UnknownEpoch)?;
    let message = signed_bytes(install_id, epoch, digest);
    ed25519::verify(EDGE_SEAL_SIG, public, &message, edge_sig).map_err(|_| Refusal::BadSignature)
}
