//! Seal, split and open.

use std::cell::Cell;
use std::io::{BufRead, BufReader, Read, Write};

use pgp::composed::{MessageBuilder, PacketBodyReader, PlainSessionKey, RawSessionKey};
use pgp::crypto::aead::{AeadAlgorithm, ChunkSize};
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::packet::{
    LiteralDataHeader, PacketTrait, PublicKeyEncryptedSessionKey, StreamDecryptor,
    SymEncryptedProtectedDataConfig,
};
use pgp::types::{DecryptionKey, EskType, KeyDetails, Password, PkeskVersion, Tag};
use rand::TryRng;
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;

use crate::packets::{Metered, at_end, next_packet};
use crate::{Budget, Certificate, Error, SecretKey, Subkey};

pub(crate) const CIPHER: SymmetricKeyAlgorithm = SymmetricKeyAlgorithm::AES256;
pub(crate) const MODE: AeadAlgorithm = AeadAlgorithm::Ocb;
const SESSION_KEY_BYTES: usize = 32;
/// Both the encryption chunk and the packet part that is held in memory.
pub(crate) const CHUNK: ChunkSize = ChunkSize::C64KiB;

/// Encrypts `plaintext` to the ML-KEM-768+X25519 subkey of `certificate`, and with `compat_x25519` also
/// to its X25519 subkey. Writes the encrypted body to `seipd` and returns the session-key packets.
///
/// **This does not check whether the key has expired. The caller must, before the call** (B5.2, INV-6).
/// This crate has no clock. Which expiry counts is open (SCR-019).
///
/// # Errors
/// On any error, throw away what was written to `seipd`.
pub fn seal_message(
    certificate: &Certificate,
    compat_x25519: bool,
    plaintext: impl Read,
    seipd: &mut impl Write,
) -> Result<Vec<u8>, Error> {
    let mut subkeys = vec![certificate.subkey(Subkey::MlKem768X25519)?];
    if compat_x25519 {
        subkeys.push(certificate.subkey(Subkey::X25519)?);
    }
    check_random(&mut SysRng)?;
    let mut random = UnwrapErr(SysRng);

    // The builder is given no recipient, so it writes the body alone.
    let mut body =
        MessageBuilder::from_reader("", plaintext).seipd_v2(&mut random, CIPHER, MODE, CHUNK);
    body.partial_chunk_size(CHUNK.as_byte_size())
        .map_err(encrypt_error)?;
    let mut pkesk = Vec::new();
    for subkey in subkeys {
        PublicKeyEncryptedSessionKey::from_session_key_v6(
            &mut random,
            body.session_key(),
            subkey,
            false,
        )
        .and_then(|packet| packet.to_writer_with_header(&mut pkesk))
        .map_err(encrypt_error)?;
    }
    body.to_writer(&mut random, &mut *seipd)
        .map_err(encrypt_error)?;
    seipd.flush().map_err(|error| Error::Io(error.kind()))?;
    Ok(pkesk)
}

/// One draw that may fail, before the library's draws, which may not.
fn check_random(source: &mut impl TryRng) -> Result<(), Error> {
    source
        .try_fill_bytes(&mut [0; SESSION_KEY_BYTES])
        .map_err(|_| Error::RandomSource)
}

fn encrypt_error(error: pgp::errors::Error) -> Error {
    match error {
        pgp::errors::Error::IO { source, .. } => Error::Io(source.kind()),
        _ => Error::Encrypt,
    }
}

/// Splits a whole message into its session-key packets and its encrypted body. Nothing is encoded
/// again: the two parts joined are `message`.
///
/// This checks the form only. Whether the message was changed shows when it is opened.
///
/// # Errors
/// Anything but session-key packets followed by one encrypted body, in the one format this crate reads.
pub fn split_pkesk<'m>(
    message: &'m [u8],
    budget: &mut Budget,
) -> Result<(&'m [u8], &'m [u8]), Error> {
    budget.require_depth(1)?;
    let cause = Cell::new(None);
    let mut source = Metered {
        source: message,
        left: &mut budget.bytes,
        cause: &cause,
    };
    let mut walk = || {
        let mut at = 0;
        while let Some(mut packet) = next_packet(&mut source, &mut budget.packets)? {
            if packet.packet_header().tag() == Tag::PublicKeyEncryptedSessionKey {
                read_session_key(packet)?;
                at = message.len().saturating_sub(source.source.len());
                continue;
            }
            read_body_header(&mut packet)?;
            packet.skip().map_err(|_| Error::Damaged)?;
            if at == 0 {
                return Err(Error::NoSessionKey);
            }
            return if at_end(&mut source)? {
                Ok(message.split_at(at))
            } else {
                Err(Error::UnexpectedPacket)
            };
        }
        Err(Error::Damaged)
    };
    let split = walk();
    split.map_err(|error| cause.take().unwrap_or(error))
}

/// Decrypts a message that is stored in two parts, and writes the plaintext to `plaintext`.
///
/// Holds about two encryption chunks. Messages of this crate have chunks of 64 KiB; the format lets
/// another sender choose up to 4 MiB.
///
/// **Only the body is authenticated.** A session-key packet that was changed, added or removed is not
/// noticed while another one opens the message. The edge seal signature covers `pkesk` (B5.2, step 7),
/// and checking it is up to the caller.
///
/// Signatures inside the message are skipped, **not verified**.
///
/// # Errors
/// **On any error, do not use what was written to `plaintext`.** The end of the message is checked
/// last, so a message that was cut off or changed may have been written in part.
pub fn open_message(
    pkesk: &[u8],
    seipd: impl Read,
    key: &SecretKey,
    plaintext: &mut impl Write,
    budget: &mut Budget,
) -> Result<(), Error> {
    budget.require_depth(2)?;
    let cause = Cell::new(None);
    open(pkesk, seipd, key, plaintext, budget, &cause)
        .map_err(|error| cause.take().unwrap_or(error))
}

fn open(
    pkesk: &[u8],
    seipd: impl Read,
    key: &SecretKey,
    plaintext: &mut impl Write,
    budget: &mut Budget,
    cause: &Cell<Option<Error>>,
) -> Result<(), Error> {
    let mut source = Metered {
        source: pkesk,
        left: &mut budget.bytes,
        cause,
    };
    let mut packets = Vec::new();
    while let Some(packet) = next_packet(&mut source, &mut budget.packets)? {
        packets.push(read_session_key(packet)?);
    }
    if packets.is_empty() {
        return Err(Error::NoSessionKey);
    }

    let mut source = Metered {
        source: BufReader::new(seipd),
        left: &mut budget.bytes,
        cause,
    };
    let mut body = next_packet(&mut source, &mut budget.packets)?.ok_or(Error::Damaged)?;
    let (chunk, salt) = read_body_header(&mut body)?;
    let session_key = find_session_key(&packets, key).ok_or(Error::WrongKey)?;
    let mut contents = StreamDecryptor::v2(CIPHER, MODE, chunk, &salt, session_key.as_ref(), body)
        .map_err(|_| Error::Damaged)?;
    copy_literal(&mut contents, plaintext, &mut budget.packets)?;
    contents
        .into_inner()
        .and_then(PacketBodyReader::into_inner)
        .map_err(|_| Error::Damaged)?;
    if !at_end(&mut source)? {
        return Err(Error::UnexpectedPacket);
    }
    plaintext.flush().map_err(|error| Error::Io(error.kind()))
}

/// Copies the one literal packet out, and reads to the end so that the final tag is checked.
fn copy_literal(
    contents: &mut impl BufRead,
    plaintext: &mut impl Write,
    packets_left: &mut u32,
) -> Result<(), Error> {
    let mut found = false;
    while let Some(mut packet) = next_packet(&mut *contents, packets_left)? {
        match packet.packet_header().tag() {
            Tag::LiteralData if !found => {
                found = true;
                LiteralDataHeader::try_from_reader(&mut packet).map_err(|_| Error::Damaged)?;
                loop {
                    let part = packet.fill_buf().map_err(|_| Error::Damaged)?;
                    if part.is_empty() {
                        break;
                    }
                    let length = part.len();
                    plaintext
                        .write_all(part)
                        .map_err(|error| Error::Io(error.kind()))?;
                    packet.consume(length);
                }
            }
            Tag::OnePassSignature | Tag::Signature | Tag::Padding | Tag::Marker => {}
            _ => return Err(Error::UnexpectedPacket),
        }
        packet.skip().map_err(|_| Error::Damaged)?;
    }
    if found { Ok(()) } else { Err(Error::Damaged) }
}

fn read_session_key<R: BufRead>(
    mut packet: PacketBodyReader<R>,
) -> Result<PublicKeyEncryptedSessionKey, Error> {
    let header = packet.packet_header();
    if header.tag() != Tag::PublicKeyEncryptedSessionKey {
        return Err(Error::UnexpectedPacket);
    }
    let session_key = PublicKeyEncryptedSessionKey::try_from_reader(header, &mut packet)
        .map_err(|_| Error::Damaged)?;
    if session_key.version() != PkeskVersion::V6 {
        return Err(Error::SessionKeyVersion);
    }
    let algorithm = session_key.algorithm().map_err(|_| Error::Damaged)?;
    if Subkey::from_algorithm(algorithm).is_none() {
        return Err(Error::SessionKeyAlgorithm);
    }
    packet.into_inner().map_err(|_| Error::Damaged)?;
    Ok(session_key)
}

fn read_body_header<R: BufRead>(
    packet: &mut PacketBodyReader<R>,
) -> Result<(ChunkSize, [u8; 32]), Error> {
    if packet.packet_header().tag() != Tag::SymEncryptedProtectedData {
        return Err(Error::UnexpectedPacket);
    }
    // The library has no name for an unknown version.
    let version = packet.fill_buf().map_err(|_| Error::Damaged)?.first();
    if version.is_some_and(|version| *version != 2) {
        return Err(Error::BodyVersion);
    }
    match SymEncryptedProtectedDataConfig::try_from_reader(packet) {
        Ok(SymEncryptedProtectedDataConfig::V2 { sym_alg, .. }) if sym_alg != CIPHER => {
            Err(Error::Cipher)
        }
        Ok(SymEncryptedProtectedDataConfig::V2 { aead, .. }) if aead != MODE => Err(Error::Mode),
        Ok(SymEncryptedProtectedDataConfig::V2 {
            chunk_size, salt, ..
        }) => Ok((chunk_size, salt)),
        _ => Err(Error::Damaged),
    }
}

fn find_session_key(
    packets: &[PublicKeyEncryptedSessionKey],
    key: &SecretKey,
) -> Option<RawSessionKey> {
    for packet in packets {
        for subkey in &key.0.secret_subkeys {
            if !packet.match_identity(&subkey.key)
                || packet.algorithm().ok() != Some(subkey.key.algorithm())
            {
                continue;
            }
            let Ok(values) = packet.values() else {
                continue;
            };
            if let Ok(Ok(PlainSessionKey::V6 {
                key: ref session_key,
            })) = subkey.key.decrypt(&Password::empty(), values, EskType::V6)
                && session_key.len() == SESSION_KEY_BYTES
            {
                return Some(session_key.clone());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    struct NoRandomness;

    impl TryRng for NoRandomness {
        type Error = std::io::Error;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Err(std::io::Error::other("none"))
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Err(std::io::Error::other("none"))
        }

        fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Self::Error> {
            Err(std::io::Error::other("none"))
        }
    }

    #[test]
    fn a_random_source_that_fails_is_an_error() {
        assert_eq!(check_random(&mut NoRandomness), Err(Error::RandomSource));
        assert_eq!(check_random(&mut SysRng), Ok(()));
    }
}
