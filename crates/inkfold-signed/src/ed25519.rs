//! Ed25519 (RFC 8032) over bytes that start with a label of the registry: signing, and one strict check (spec B6.5 and
//! B6.10, SCR-049, decisions 3 and 9).
//!
//! Not reviewed by a cryptographer. The check is the one that SCR-049 fixes for a `KeyBundle`. Another signed object
//! says in a text of its own that it wants this one.

use core::fmt;

use ed25519_dalek::{Signature, Signer, VerifyingKey};
use zeroize::ZeroizeOnDrop;

use crate::labels::Label;

#[cfg(test)]
mod tests;

/// The length of a signature: `R` and then `S`, 32 bytes each.
pub const SIGNATURE_LEN: usize = 64;

/// A private key: wiped when dropped, and without `Debug`.
pub struct SigningKey(ed25519_dalek::SigningKey);

/// Stops the build if the library's key is not wiped: that needs its feature `zeroize`, and nothing else shows its loss.
const _: () = {
    const fn wiped_when_dropped<T: ZeroizeOnDrop>() {}
    wiped_when_dropped::<ed25519_dalek::SigningKey>();
};

impl SigningKey {
    /// The key of a seed, which is the private key of RFC 8032. The caller keeps the seed in a `Zeroizing`.
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(ed25519_dalek::SigningKey::from_bytes(seed))
    }

    /// The public half. Nothing gives out the private one.
    #[must_use]
    pub fn public_half(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    fn sign_bytes(&self, message: &[u8]) -> [u8; SIGNATURE_LEN] {
        self.0.sign(message).to_bytes()
    }
}

/// Why nothing was signed, or why a signature does not count. None carries data (INV-7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The bytes do not start with the label. No key was used.
    WrongLabel,
    /// The key did not sign the bytes, or it is no key that can be used.
    NotSigned,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::WrongLabel => "the bytes do not start with the expected label",
            Self::NotSigned => "the key did not sign the bytes",
        })
    }
}

impl core::error::Error for Refusal {}

/// Signs `message`, label included, with no context and no hash before it.
///
/// # Errors
///
/// [`Refusal::WrongLabel`] if `message` does not start with `label`.
pub fn sign(
    label: Label,
    key: &SigningKey,
    message: &[u8],
) -> Result<[u8; SIGNATURE_LEN], Refusal> {
    labelled(label, message)?;
    Ok(key.sign_bytes(message))
}

/// Checks strictly that `public` signed `message`, label included.
///
/// Refused are an `S` that is not reduced, a key or an `R` that is no point or has small order, and all that does not
/// fulfil the equation without the factor 8. A key can make more than one signature that holds for a message.
///
/// # Errors
///
/// [`Refusal::WrongLabel`] if `message` does not start with `label`, before the signature is looked at. Then
/// [`Refusal::NotSigned`].
pub fn verify(
    label: Label,
    public: &[u8; 32],
    message: &[u8],
    signature: &[u8; SIGNATURE_LEN],
) -> Result<(), Refusal> {
    labelled(label, message)?;
    if holds(public, message, signature) {
        Ok(())
    } else {
        Err(Refusal::NotSigned)
    }
}

/// Whether `public` is a key that can be used: a point, and not one of small order. [`verify`] refuses every other one too,
/// and does not say that it was the key. This is for a caller that has to say so (SCR-033, row 6).
///
/// Not reviewed by a cryptographer.
#[must_use]
pub fn usable(public: &[u8; 32]) -> bool {
    VerifyingKey::from_bytes(public).is_ok_and(|key| !key.is_weak())
}

fn labelled(label: Label, message: &[u8]) -> Result<(), Refusal> {
    if message.starts_with(label.as_bytes()) {
        Ok(())
    } else {
        Err(Refusal::WrongLabel)
    }
}

fn holds(public: &[u8; 32], message: &[u8], signature: &[u8; SIGNATURE_LEN]) -> bool {
    VerifyingKey::from_bytes(public).is_ok_and(|key| {
        key.verify_strict(message, &Signature::from_bytes(signature))
            .is_ok()
    })
}
