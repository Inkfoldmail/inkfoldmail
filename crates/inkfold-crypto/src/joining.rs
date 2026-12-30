//! What an app computes to join: the keys of an invite and of a device link, the signed objects of both, and the
//! hand-over of the account root key (ARK) to a new device (SCR-070, SCR-071). No network, no storage, no clock.
//!
//! **Not reviewed by a cryptographer: for disposable test keys only** (spec B6.9). The bytes may still change.
//!
//! A signed object is `label ‖ LP(field 1) ‖ … ‖ signature`, with 64 bytes of signature. Every reader takes the length
//! and the fields out of its budget, or refuses and takes nothing; then it checks the signature strictly (SCR-049,
//! decision 3) over the bytes as they came; and only then it reads a field.
//!
//! No vault binary may link this module (INV-3, `cargo xtask check-layers`).

use core::fmt;

use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::ed25519::{self, SIGNATURE_LEN, SigningKey};
use crate::fields::{self, Budget, Field, Value};
use crate::hpke::Secret;
use crate::labels::{self, Label};

mod invite;
mod link;
#[cfg(test)]
mod tests;

pub use invite::{
    Descriptor, EnrolmentBinding, MAX_DESCRIPTOR_LEN, Mode, base_address, read_binding,
    read_descriptor, sign_binding, sign_descriptor,
};
pub use link::{
    Approval, ArkToHandOver, CheckedHandover, HandedOver, Handover, HandoverId, Member, SEALED_LEN,
    SealedArk, check_approval, commitment, link_code, open_ark, read_handover, seal_ark,
    sign_approval, sign_handover, six_digits,
};

/// The length of the secret in an invite or a link, which its maker draws from the system's random source.
pub const JOIN_SECRET_LEN: usize = 16;

/// Why nothing came back. None carries data (INV-7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The caller's own input is one that no object may hold.
    Refused,
    /// The [`Budget`] does not cover the bytes or the fields. Nothing was taken out of it.
    OverBudget,
    /// The bytes are not the expected object.
    Malformed,
    /// The key did not sign the bytes, or it is no key that can be used.
    NotSigned,
    /// It is signed, but for something else than what the caller holds.
    NotOwn,
    /// The number does not fit the commitment. There are no digits.
    Commitment,
    /// The system gave no randomness. Nothing was sealed.
    Randomness,
    /// A library failed and nothing was made, above all because the new device's public key is not a valid one.
    Failed,
    /// The hand-over did not open, or what it holds has another form. It does not say which, or why.
    Open,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Refused => "the input was refused",
            Self::OverBudget => "the input is larger than the budget allows",
            Self::Malformed => "the bytes are not the expected object",
            Self::NotSigned => "the key did not sign the bytes",
            Self::NotOwn => "the object is for something else",
            Self::Commitment => "the number does not fit the commitment",
            Self::Randomness => "the system gave no randomness",
            Self::Failed => "nothing could be made",
            Self::Open => "the hand-over could not be opened",
        })
    }
}

impl core::error::Error for Error {}

/// The seed of an invite's key: an Ed25519 private key, not a scalar (SCR-070, decision 1).
///
/// # Errors
///
/// [`Error::Failed`], which cannot happen for 32 bytes.
pub fn invite_seed(
    secret: &[u8; JOIN_SECRET_LEN],
    account_uuid: &[u8; 16],
) -> Result<Secret, Error> {
    seed(secret, account_uuid, labels::INVITE_SIG)
}

/// The seed of a link's key, as [`invite_seed`] with a label of its own (SCR-071, decision 1).
///
/// # Errors
///
/// [`Error::Failed`], which cannot happen for 32 bytes.
pub fn link_seed(secret: &[u8; JOIN_SECRET_LEN], account_uuid: &[u8; 16]) -> Result<Secret, Error> {
    seed(secret, account_uuid, labels::LINK_SIG)
}

/// HKDF-SHA256, extract and then expand to 32 bytes.
fn seed(secret: &[u8], account_uuid: &[u8; 16], info: &str) -> Result<Secret, Error> {
    let mut okm = Zeroizing::new(vec![0; 32]);
    Hkdf::<Sha256>::new(Some(account_uuid), secret)
        .expand(info.as_bytes(), &mut okm)
        .map_err(|_| Error::Failed)?;
    Ok(Secret(okm))
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// The object: the signed part, then its signature.
fn sign(label: Label, object: &[Value<'_>], key: &SigningKey) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    fields::write(label, object, &mut bytes);
    let signature = ed25519::sign(label, key, &bytes).map_err(|_| Error::Failed)?;
    bytes.extend_from_slice(&signature);
    Ok(bytes)
}

/// Takes `object` and `fields` out of the budget, or nothing: the first step of every reader (SCR-049, decision 7).
fn charge(object: &[u8], fields: usize, budget: &mut Budget) -> Result<(), Error> {
    let (Some(bytes), Some(fields)) = (
        budget.bytes.checked_sub(object.len()),
        budget.fields.checked_sub(fields),
    ) else {
        return Err(Error::OverBudget);
    };
    *budget = Budget { bytes, fields };
    Ok(())
}

/// The signed part of `object` and its `N` fields, none of which holds another. The order is that of SCR-049,
/// decision 7: the budget, the label, the signature, the fields.
fn read<'a, const N: usize>(
    label: Label,
    object: &'a [u8],
    public: &[u8; 32],
    budget: &mut Budget,
) -> Result<(&'a [u8], [Field<'a>; N]), Error> {
    charge(object, N, budget)?;
    read_charged(label, object, public)
}

/// [`read`] without its first step.
fn read_charged<'a, const N: usize>(
    label: Label,
    object: &'a [u8],
    public: &[u8; 32],
) -> Result<(&'a [u8], [Field<'a>; N]), Error> {
    let (signed_part, signature) = object
        .split_last_chunk::<SIGNATURE_LEN>()
        .ok_or(Error::Malformed)?;
    ed25519::verify(label, public, signed_part, signature).map_err(|refusal| match refusal {
        ed25519::Refusal::WrongLabel => Error::Malformed,
        ed25519::Refusal::NotSigned => Error::NotSigned,
    })?;
    let mut inside = Budget {
        bytes: signed_part.len(),
        fields: N,
    };
    let fields = fields::read(label, signed_part, &mut inside).map_err(malformed)?;
    Ok((signed_part, fields))
}

fn malformed(_: fields::Refusal) -> Error {
    Error::Malformed
}
