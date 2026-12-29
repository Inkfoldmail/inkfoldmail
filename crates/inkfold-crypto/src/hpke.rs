//! HPKE in base mode for the two suites of spec B6.6: the only door to it in the product.
//!
//! Each call to [`seal_once`] makes a fresh encapsulation, and there is no way to use one again. The
//! interface is provisional until `spec/crypto.md` is written.

use std::fmt;
use std::ops::Deref;

use hpke_rs::hpke_types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
use hpke_rs::libcrux::HpkeLibcrux;
use hpke_rs::{Hpke, HpkePrivateKey, HpkePublicKey, Mode};
use hpke_rs_crypto::error::Error as LibraryError;
use hpke_rs_crypto::{HpkeCrypto, HpkeDefaultPrng, TryCryptoRng, TryRng};
use zeroize::Zeroizing;

/// A private key of either suite is 32 bytes.
const PRIVATE_KEY_LEN: usize = 32;

/// An HPKE suite. `suite as u16` is the number an envelope carries (spec B5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum Suite {
    /// DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, `ChaCha20Poly1305`, from RFC 9180.
    X25519 = 0x0001,
    /// MLKEM768-X25519 ("X-Wing", KEM `0x647a`), HKDF-SHA256, `ChaCha20Poly1305`, as
    /// draft-ietf-hpke-pq-05 defines it. The known-answer tests come from that revision.
    XWing = 0x0002,
}

impl Suite {
    /// The suite with this number, or `None` if spec B6.6 lists none.
    #[must_use]
    pub const fn from_number(number: u16) -> Option<Self> {
        match number {
            0x0001 => Some(Self::X25519),
            0x0002 => Some(Self::XWing),
            _ => None,
        }
    }

    /// The length of a public key, in bytes.
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::X25519 => 32,
            Self::XWing => 1216,
        }
    }

    /// The length of an encapsulation, in bytes.
    #[must_use]
    pub const fn encapsulation_len(self) -> usize {
        match self {
            Self::X25519 => 32,
            Self::XWing => 1120,
        }
    }

    const fn kem(self) -> KemAlgorithm {
        match self {
            Self::X25519 => KemAlgorithm::DhKem25519,
            Self::XWing => KemAlgorithm::XWingDraft06,
        }
    }

    fn library<R: TryCryptoRng>(self, prng: R) -> Hpke<HpkeLibcrux<R>> {
        Hpke::new_with_rng(
            Mode::Base,
            self.kem(),
            KdfAlgorithm::HkdfSha256,
            AeadAlgorithm::ChaCha20Poly1305,
            prng,
        )
    }
}

/// What failed. It carries no data, so it can be logged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HpkeError {
    /// The public key has the wrong length for the suite.
    PublicKeyLength,
    /// The private key has the wrong length.
    PrivateKeyLength,
    /// The encapsulation has the wrong length for the suite.
    EncapsulationLength,
    /// The system gave no randomness.
    Randomness,
    /// The message could not be sealed: the public key is not a valid one, or the library failed on
    /// the way, its random generator included.
    Seal,
    /// The message could not be opened: a wrong key, or a changed input.
    Open,
}

impl fmt::Display for HpkeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::PublicKeyLength => "the public key has the wrong length",
            Self::PrivateKeyLength => "the private key has the wrong length",
            Self::EncapsulationLength => "the encapsulation has the wrong length",
            Self::Randomness => "the system gave no randomness",
            Self::Seal => "the message could not be sealed",
            Self::Open => "the message could not be opened",
        })
    }
}

impl std::error::Error for HpkeError {}

/// The generator for [`open`]. The library asks for one at set-up, but opening draws nothing from it;
/// if that ever changed, `open` would fail.
struct NoRandomness;

impl TryRng for NoRandomness {
    type Error = LibraryError;

    fn try_next_u32(&mut self) -> Result<u32, LibraryError> {
        Err(LibraryError::InsufficientRandomness)
    }

    fn try_next_u64(&mut self) -> Result<u64, LibraryError> {
        Err(LibraryError::InsufficientRandomness)
    }

    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), LibraryError> {
        Err(LibraryError::InsufficientRandomness)
    }
}

impl TryCryptoRng for NoRandomness {}

/// Secret bytes: wiped when dropped, and not shown by `Debug`.
pub struct Secret(pub(crate) Zeroizing<Vec<u8>>);

impl Deref for Secret {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(..)")
    }
}

/// A key pair for one suite.
#[derive(Debug)]
pub struct KeyPair {
    /// The private key.
    pub private_key: Secret,
    /// The public key.
    pub public_key: Vec<u8>,
}

/// One sealed message.
#[derive(Debug)]
pub struct Sealed {
    /// The encapsulation, which the receiver needs to open the ciphertext.
    pub encapsulation: Vec<u8>,
    /// The ciphertext, with its tag.
    pub ciphertext: Vec<u8>,
}

/// Makes a key pair from the system's randomness.
///
/// # Errors
///
/// [`HpkeError::Randomness`] if the system gives none.
pub fn generate_key_pair(suite: Suite) -> Result<KeyPair, HpkeError> {
    // Not the library's own `generate_key_pair`: that one gives the private key's bytes back only
    // with a feature that also prints them in `Debug`.
    let (public_key, private_key) = <HpkeLibcrux>::try_prng()
        .and_then(|mut prng| <HpkeLibcrux>::kem_key_gen(suite.kem(), &mut prng))
        .map_err(|_| HpkeError::Randomness)?;
    Ok(KeyPair {
        private_key: Secret(Zeroizing::new(private_key)),
        public_key,
    })
}

/// Seals one message to a public key, under an encapsulation of its own.
///
/// # Errors
///
/// [`HpkeError::PublicKeyLength`]; [`HpkeError::Randomness`] if the system gives none; or
/// [`HpkeError::Seal`], above all if a key of the right length is not a valid one.
pub fn seal_once(
    suite: Suite,
    public_key: &[u8],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Sealed, HpkeError> {
    if public_key.len() != suite.public_key_len() {
        return Err(HpkeError::PublicKeyLength);
    }
    let prng = <HpkeLibcrux>::try_prng().map_err(|_| HpkeError::Randomness)?;
    let public_key = HpkePublicKey::from(public_key);
    let (encapsulation, ciphertext) = suite
        .library(prng)
        .seal(&public_key, info, aad, plaintext, None, None, None)
        .map_err(|_| HpkeError::Seal)?;
    Ok(Sealed {
        encapsulation,
        ciphertext,
    })
}

/// Opens one message with the receiver's private key. It needs no randomness.
///
/// # Errors
///
/// [`HpkeError::PrivateKeyLength`] or [`HpkeError::EncapsulationLength`]. Otherwise
/// [`HpkeError::Open`], which says only that the message did not open, and never why.
pub fn open(
    suite: Suite,
    private_key: &[u8],
    encapsulation: &[u8],
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Secret, HpkeError> {
    if private_key.len() != PRIVATE_KEY_LEN {
        return Err(HpkeError::PrivateKeyLength);
    }
    if encapsulation.len() != suite.encapsulation_len() {
        return Err(HpkeError::EncapsulationLength);
    }
    suite
        .library(NoRandomness)
        .open(
            encapsulation,
            &HpkePrivateKey::from(private_key),
            info,
            aad,
            ciphertext,
            None,
            None,
            None,
        )
        .map(|plaintext| Secret(Zeroizing::new(plaintext)))
        .map_err(|_| HpkeError::Open)
}

#[cfg(test)]
mod tests;
