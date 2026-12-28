//! Certificates and secret keys, in binary form.

use std::cell::Cell;
use std::fmt;
use std::io::{BufRead, Read};

use pgp::composed::{
    Deserializable, PacketBodyReader, SignedPublicKey, SignedPublicSubKey, SignedSecretKey,
};
use pgp::crypto::public_key::PublicKeyAlgorithm;
use pgp::packet::{PublicSubkey, SecretSubkey, Signature, SignatureType};
use pgp::types::{KeyDetails, KeyVersion, Tag};

use crate::packets::{Metered, at_end, next_packet};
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
    /// Parses one certificate and verifies every signature in it.
    ///
    /// A signature that is not version 6, is malformed, or stands after a packet that its type is not for
    /// is refused, so that no revocation is passed over. **That refuses a whole certificate for one older
    /// certification by a third party.** Certifications by others are refused in any version.
    ///
    /// A subkey that cannot be parsed, and a subkey or user id without a signature, are refused as well, so
    /// that an older subkey never stands in for a newer one unnoticed. User ids come before the subkeys. What was taken out of the
    /// certificate whole, a subkey with its signatures or a revocation, cannot be seen at all.
    ///
    /// # Errors
    /// [`Error::Certificate`] for a bad signature or a revoked certificate; [`Error::SignatureVersion`] for
    /// a signature that is not version 6; [`Error::Unsigned`] for a missing one; otherwise what the bytes or the budget call for.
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
    /// Its packets must have the form that [`Certificate::from_bytes`] asks for. Its signatures are not
    /// verified.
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
/// What it would drop without a word is refused here: a signature may be a revocation, and a subkey may
/// be the newest.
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
    // The key or user id that the next signature is about.
    let mut owner = primary;
    let mut unsigned = false;
    let mut walk = || {
        while let Some(mut packet) = next_packet(&mut source, &mut budget.packets)? {
            let tag = packet.packet_header().tag();
            // The library stops at a user id behind a subkey, and drops the subkeys that follow.
            if first != (tag == primary) || (tag == Tag::UserId && owner == subkey) {
                return Err(Error::UnexpectedPacket);
            }
            first = false;
            if tag == Tag::Signature {
                check_signature(&mut packet, owner)?;
                unsigned = false;
            } else if tag == primary || tag == subkey || tag == Tag::UserId {
                if unsigned {
                    return Err(Error::Unsigned);
                }
                if tag != Tag::UserId {
                    check_key(&mut packet)?;
                }
                owner = tag;
                unsigned = tag != primary;
            } else {
                return Err(Error::UnexpectedPacket);
            }
            packet.skip().map_err(|_| Error::Damaged)?;
        }
        if unsigned {
            Err(Error::Unsigned)
        } else {
            Ok(())
        }
    };
    let walked = walk();
    walked.map_err(|error| cause.take().unwrap_or(error))?;
    if first { Err(Error::Damaged) } else { Ok(()) }
}

/// The library drops a signature that it cannot read, that has bytes left over, or whose type does not
/// belong to the packet before it.
fn check_signature<R: BufRead>(packet: &mut PacketBodyReader<R>, owner: Tag) -> Result<(), Error> {
    let version = packet.fill_buf().map_err(|_| Error::Damaged)?.first();
    if version.is_some_and(|version| *version != 6) {
        return Err(Error::SignatureVersion);
    }
    let signature = Signature::try_from_reader(packet.packet_header(), &mut *packet)
        .map_err(|_| Error::Damaged)?;
    if !at_end(packet)? {
        return Err(Error::Damaged);
    }
    let typ = signature.typ();
    let belongs = match owner {
        Tag::UserId => signature.is_certification(),
        Tag::PublicSubkey | Tag::SecretSubkey => matches!(
            typ,
            Some(SignatureType::SubkeyBinding | SignatureType::SubkeyRevocation)
        ),
        _ => matches!(typ, Some(SignatureType::Key | SignatureType::KeyRevocation)),
    };
    if belongs {
        Ok(())
    } else {
        Err(Error::UnexpectedPacket)
    }
}

/// A key packet starts with its version, four bytes of creation time and its algorithm. The library
/// drops a subkey that it cannot parse, and a public one with bytes left over. A primary key like that is
/// an error there.
fn check_key<R: BufRead>(packet: &mut PacketBodyReader<R>) -> Result<(), Error> {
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
    let packet_header = packet.packet_header();
    let mut body = header.chain(packet);
    let parsed = match packet_header.tag() {
        Tag::PublicSubkey => PublicSubkey::try_from_reader(packet_header, &mut body).is_ok(),
        Tag::SecretSubkey => SecretSubkey::try_from_reader(packet_header, &mut body).is_ok(),
        _ => return Ok(()),
    };
    if parsed && at_end(&mut body)? {
        Ok(())
    } else {
        Err(Error::Damaged)
    }
}
