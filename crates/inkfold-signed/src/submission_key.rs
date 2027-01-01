//! The signed record of a submission key (SCR-149): the vault's reader. The edge seal key signs it, and the
//! vault acts on when the key ends.
//!
//! For disposable test keys only. Not reviewed by a human cryptographer.
//!
//! No type here that holds content derives `Debug`.

use core::fmt;

use sha2::{Digest, Sha256};

use crate::ed25519::{self, SIGNATURE_LEN};
use crate::fields::{self, Budget};
use crate::labels::SUBMISSION_KEY_SIG;
use crate::seal::SealKeys;

#[cfg(test)]
mod tests;

/// The length of a record, always.
pub const LEN: usize = 1_407;

/// What the reading of one record uses: the signed bytes, and 5 fields with 2 nested ones.
pub const BUDGET: Budget = Budget {
    bytes: LEN - SIGNATURE_LEN,
    fields: 7,
};

/// HPKE suite 0x0002, the only one.
const SUITE: [u8; 2] = [0, 2];
/// The length of a public key of that suite.
const KEY_LEN: usize = 1_216;
/// From `not_before` to `not_after`: 8 days.
const VALID: u64 = 691_200;
/// From `not_before` to the end of the key: 21 days.
const KEPT: u64 = 1_814_400;

/// What a record that holds says.
pub struct KeyRecord {
    /// SHA-256 of the public key.
    pub key_id: [u8; 32],
    /// When the key ends, in Unix seconds.
    pub ends: u64,
}

/// Why a record does not count. None carries data (INV-7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The [`Budget`] does not cover a record.
    OverBudget,
    /// It is not [`LEN`] bytes long.
    WrongLength,
    /// No configured seal key signed it as the record of a submission key.
    NotSigned,
    /// It is signed and says something that no record may.
    Malformed,
    /// It is the record of another install.
    OtherInstall,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::OverBudget => "the key record is larger than the budget allows",
            Self::WrongLength => "the key record has the wrong length",
            Self::NotSigned => "no seal key signed the key record",
            Self::Malformed => "the key record is malformed",
            Self::OtherInstall => "the key record is of another install",
        })
    }
}

impl core::error::Error for Refusal {}

/// Reads the record of one submission key. **No field is read before the signature holds.** `install_id` comes from the
/// reader's own configuration.
///
/// Every epoch in `keys` counts, so a record signed with a stolen old key passes (O-24). Takes [`BUDGET`] out of
/// `budget`, also for a record that is refused for what it holds.
///
/// # Errors
///
/// The first that applies: [`Refusal::WrongLength`], [`Refusal::OverBudget`], [`Refusal::NotSigned`],
/// [`Refusal::Malformed`], [`Refusal::OtherInstall`], and [`Refusal::Malformed`] for an end that no `u64` holds.
pub fn read(
    keys: &SealKeys,
    install_id: &[u8; 16],
    record: &[u8],
    budget: &mut Budget,
) -> Result<KeyRecord, Refusal> {
    let Some((signed, signature)) = record
        .split_last_chunk::<SIGNATURE_LEN>()
        .filter(|_| record.len() == LEN)
    else {
        return Err(Refusal::WrongLength);
    };
    let (Some(bytes), Some(fields)) = (
        budget.bytes.checked_sub(BUDGET.bytes),
        budget.fields.checked_sub(BUDGET.fields),
    ) else {
        return Err(Refusal::OverBudget);
    };
    *budget = Budget { bytes, fields };
    let sealed_with = keys
        .public_keys()
        .find(|key| ed25519::verify(SUBMISSION_KEY_SIG, key, signed, signature).is_ok())
        .ok_or(Refusal::NotSigned)?;

    let mut left = BUDGET;
    let mut parts = || -> Result<_, fields::Refusal> {
        let [public, not_before, not_after, seal_epoch, install] =
            fields::read(SUBMISSION_KEY_SIG, signed, &mut left)?;
        let [suite, key] = public.structure(&mut left)?;
        Ok((
            *suite.array::<2>()?,
            key.array::<KEY_LEN>()?,
            not_before.u64()?,
            not_after.u64()?,
            seal_epoch.u32()?,
            install.array::<16>()?,
        ))
    };
    let (suite, key, not_before, not_after, seal_epoch, install) =
        parts().map_err(|_| Refusal::Malformed)?;
    // The list has no epoch 0, so a `seal_epoch` of 0 is refused here too.
    if suite != SUITE
        || not_before.checked_add(VALID) != Some(not_after)
        || keys.of_epoch(seal_epoch) != Some(sealed_with)
    {
        return Err(Refusal::Malformed);
    }
    if install != install_id {
        return Err(Refusal::OtherInstall);
    }
    let ends = not_before.checked_add(KEPT).ok_or(Refusal::Malformed)?;
    Ok(KeyRecord {
        key_id: Sha256::digest(key).into(),
        ends,
    })
}
