//! Certificates and secret keys, in binary form.

use std::cell::Cell;
use std::fmt;
use std::io::Read;

use pgp::composed::{Deserializable, SignedPublicKey, SignedPublicSubKey, SignedSecretKey};
use pgp::crypto::public_key::PublicKeyAlgorithm;
use pgp::packet::{Signature, SignatureType};
use pgp::types::{KeyDetails, KeyVersion, Tag};

use crate::packets::{Metered, next_packet};
use crate::{Budget, Error};

/// The two kinds of encryption subkey (spec B6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Subkey {
    /// Algorithm 35 of RFC 9980.
    MlKem768X25519,
    /// For clients without post-quantum support (`compat_x25519`, spec B5.2).
    X25519,
}

impl Subkey {
    pub(crate) fn from_algorithm(algorithm: PublicKeyAlgorithm) -> Option<Self> {
        match algorithm {
            PublicKeyAlgorithm::MlKem768X25519 => Some(Self::MlKem768X25519),
            PublicKeyAlgorithm::X25519 => Some(Self::X25519),
            _ => None,
        }
    }
}

/// An `OpenPGP` certificate whose own signatures have been verified.
///
/// Whose certificate it is, and whether it has expired, is for the caller to know: this crate has no
/// clock.
#[derive(Debug, Clone)]
pub struct Certificate(SignedPublicKey);

impl Certificate {
    /// Parses one certificate and verifies the signatures that the library kept.
    ///
    /// Before that, the library drops what it cannot use: a subkey it cannot parse, a subkey without a
    /// signature, and a signature of an unknown version. None of it is reported here. A dropped subkey is
    /// never sealed to: without another one of its kind, sealing gives [`Error::NoSubkey`]. A dropped
    /// revocation has no effect, as if it had been taken out of the certificate.
    ///
    /// # Errors
    /// [`Error::Certificate`] for a bad signature or a revoked certificate; otherwise what the bytes or
    /// the budget call for.
    pub fn from_bytes(bytes: &[u8], budget: &mut Budget) -> Result<Self, Error> {
        check_packets(bytes, Tag::PublicKey, Tag::PublicSubkey, budget)?;
        let key = SignedPublicKey::from_bytes(bytes).map_err(|_| Error::Damaged)?;
        if key.verify_bindings().is_err() || !key.details.revocation_signatures.is_empty() {
            return Err(Error::Certificate);
        }
        Ok(Self(key))
    }

    /// The newest encryption subkey of this kind that is not revoked. Subkeys rotate (spec B6.4).
    pub(crate) fn subkey(&self, kind: Subkey) -> Result<&SignedPublicSubKey, Error> {
        self.0
            .public_subkeys
            .iter()
            .filter(|subkey| {
                Subkey::from_algorithm(subkey.key.algorithm()) == Some(kind)
                    && may_encrypt(&subkey.signatures)
            })
            .max_by_key(|subkey| subkey.key.created_at())
            .ok_or(Error::NoSubkey(kind))
    }
}

/// The newest binding decides what a subkey is for. A revocation is final.
fn may_encrypt(signatures: &[Signature]) -> bool {
    let bound = |signature: &&Signature| signature.typ() == Some(SignatureType::SubkeyBinding);
    signatures.iter().all(|signature| bound(&signature))
        && signatures
            .iter()
            .max_by_key(|signature| signature.created())
            .is_some_and(|newest| {
                let flags = newest.key_flags();
                flags.encrypt_comms() || flags.encrypt_storage()
            })
}

/// An `OpenPGP` secret key that is not locked with a passphrase. The library wipes the key material on drop.
pub struct SecretKey(pub(crate) SignedSecretKey);

impl SecretKey {
    /// Parses one secret key. The caller wipes `bytes`.
    ///
    /// # Errors
    /// [`Error::LockedKey`] if any part of the key is locked with a passphrase; otherwise what the bytes
    /// or the budget call for.
    pub fn from_bytes(bytes: &[u8], budget: &mut Budget) -> Result<Self, Error> {
        check_packets(bytes, Tag::SecretKey, Tag::SecretSubkey, budget)?;
        let key = SignedSecretKey::from_bytes(bytes).map_err(|_| Error::Damaged)?;
        // Opening with a locked key would run the key derivation that the file itself chose.
        if key.primary_key.secret_params().is_encrypted()
            || key
                .secret_subkeys
                .iter()
                .any(|subkey| subkey.key.secret_params().is_encrypted())
        {
            return Err(Error::LockedKey);
        }
        Ok(Self(key))
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey(..)")
    }
}

/// Charges the budget for a key and checks its packets before the library parses them: one primary key
/// first, then its subkeys, signatures and user ids.
///
/// The library passes over packets before the primary key and ignores a second key. It also parses
/// every algorithm it knows, and a DSA key can make it panic, so only those of spec B6.4 get there.
fn check_packets(
    bytes: &[u8],
    primary: Tag,
    subkey: Tag,
    budget: &mut Budget,
) -> Result<(), Error> {
    budget.require_depth(1)?;
    let cause = Cell::new(None);
    let mut source = Metered {
        source: bytes,
        left: &mut budget.bytes,
        cause: &cause,
    };
    let mut first = true;
    let mut walk = || {
        while let Some(mut packet) = next_packet(&mut source, &mut budget.packets)? {
            let tag = packet.packet_header().tag();
            if first != (tag == primary) {
                return Err(Error::UnexpectedPacket);
            }
            first = false;
            if tag == primary || tag == subkey {
                check_key_header(&mut packet)?;
            } else if tag != Tag::Signature && tag != Tag::UserId {
                return Err(Error::UnexpectedPacket);
            }
            packet.skip().map_err(|_| Error::Damaged)?;
        }
        Ok(())
    };
    let walked = walk();
    walked.map_err(|error| cause.take().unwrap_or(error))?;
    if first { Err(Error::Damaged) } else { Ok(()) }
}

/// A key packet starts with its version, four bytes of creation time and its algorithm.
fn check_key_header(packet: &mut impl Read) -> Result<(), Error> {
    let mut header = [0; 6];
    packet.read_exact(&mut header).map_err(|_| Error::Damaged)?;
    let [version, .., algorithm] = header;
    if KeyVersion::from(version) != KeyVersion::V6 {
        return Err(Error::KeyVersion);
    }
    let algorithm = PublicKeyAlgorithm::from(algorithm);
    if algorithm != PublicKeyAlgorithm::Ed25519 && Subkey::from_algorithm(algorithm).is_none() {
        return Err(Error::KeyAlgorithm);
    }
    Ok(())
}
