//! Every way in which a message is refused, by name.

use std::io::{self, Read, Write};

use inkfold_pgp::{Budget, Error, open_message, seal_message, split_pkesk};
use pgp::composed::{Encryption, KeyType, MessageBuilder};
use pgp::crypto::aead::{AeadAlgorithm, ChunkSize};
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::packet::{PacketTrait, Padding, PublicKeyEncryptedSessionKey, SymEncryptedProtectedData};
use pgp::types::{CompressionAlgorithm, PacketHeaderVersion, StringToKey};

use crate::support::{
    MARKER, TEXT, account, budget, certificate, generate, only_subkey, open, random, seal, secret,
};

const AES256: SymmetricKeyAlgorithm = SymmetricKeyAlgorithm::AES256;
const OCB: AeadAlgorithm = AeadAlgorithm::Ocb;

fn split(message: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    split_pkesk(message, &mut budget())
}

/// Both ways in refuse `message`, whose session-key packets are `pkesk` bytes long.
fn assert_refused(message: &[u8], pkesk: usize, error: Error) {
    assert_eq!(split(message).unwrap_err(), error);
    let (pkesk, seipd) = message.split_at(pkesk);
    assert_eq!(open(pkesk, seipd, &secret(account())), Err(error));
}

/// A message from the library, with a body in this cipher and mode.
fn foreign(cipher: SymmetricKeyAlgorithm, mode: AeadAlgorithm) -> Vec<u8> {
    let mut builder = MessageBuilder::from_bytes("", TEXT).seipd_v2(
        &mut random(),
        cipher,
        mode,
        ChunkSize::C4KiB,
    );
    builder
        .encrypt_to_key(&mut random(), &account().to_public_key().public_subkeys[0])
        .unwrap();
    to_vec(builder)
}

fn to_vec<R: Read, E: Encryption>(builder: MessageBuilder<'_, R, E>) -> Vec<u8> {
    builder.to_vec(&mut random()).unwrap()
}

fn bytes(packet: &impl PacketTrait) -> Vec<u8> {
    let mut bytes = Vec::new();
    packet.to_writer_with_header(&mut bytes).unwrap();
    bytes
}

/// A message to the account whose decrypted contents are `contents`.
fn with_contents(contents: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let session_key = [7; 32];
    let subkey = &account().to_public_key().public_subkeys[0];
    let pkesk = PublicKeyEncryptedSessionKey::from_session_key_v6(
        &mut random(),
        &session_key[..].into(),
        subkey,
        false,
    )
    .unwrap();
    let chunk = ChunkSize::C64B;
    let seipd = SymEncryptedProtectedData::encrypt_seipdv2(
        &mut random(),
        AES256,
        OCB,
        chunk,
        &session_key,
        contents,
    )
    .unwrap();
    (bytes(&pkesk), bytes(&seipd))
}

fn literal() -> Vec<u8> {
    to_vec(MessageBuilder::from_bytes("", TEXT))
}

#[test]
fn any_changed_byte_is_an_error() {
    let (pkesk, seipd) = seal(TEXT, false);
    let key = secret(account());
    for at in 0..pkesk.len() {
        let mut changed = pkesk.clone();
        changed[at] ^= 1;
        assert!(open(&changed, &seipd, &key).is_err(), "pkesk byte {at}");
    }
    // The last 16 bytes are the final tag.
    for at in 0..seipd.len() {
        for bit in 0..8 {
            let mut changed = seipd.clone();
            changed[at] ^= 1 << bit;
            assert!(open(&pkesk, &changed, &key).is_err(), "seipd byte {at}");
        }
    }
}

/// `OpenPGP` does not authenticate the session-key packets together. With two of them, a change to one
/// goes unnoticed as long as the other opens the message.
#[test]
fn a_change_to_one_of_two_session_key_packets_shows_only_without_the_other() {
    let (mut pkesk, seipd) = seal(TEXT, true);
    // Inside the ML-KEM ciphertext of the first packet.
    pkesk[600] ^= 1;
    assert_eq!(open(&pkesk, &seipd, &secret(account())).unwrap(), TEXT);
    assert_eq!(
        open(&pkesk, &seipd, &only_subkey(account(), 0)),
        Err(Error::WrongKey)
    );
}

#[test]
fn a_changed_byte_in_a_long_body_is_an_error() {
    let (pkesk, seipd) = seal(&vec![b'x'; 200_000], false);
    let key = secret(account());
    for at in [
        100,
        65_538,
        70_000,
        140_000,
        seipd.len() - 17,
        seipd.len() - 1,
    ] {
        let mut changed = seipd.clone();
        changed[at] ^= 1;
        assert_eq!(
            open(&pkesk, &changed, &key),
            Err(Error::Damaged),
            "byte {at}"
        );
    }
}

#[test]
fn a_truncated_message_is_an_error() {
    let key = secret(account());
    let (pkesk, seipd) = seal(TEXT, false);
    for length in 0..seipd.len() {
        assert_eq!(open(&pkesk, &seipd[..length], &key), Err(Error::Damaged));
        let message = [&pkesk[..], &seipd[..length]].concat();
        assert_eq!(split(&message).unwrap_err(), Error::Damaged);
    }
    for length in 1..pkesk.len() {
        assert_eq!(open(&pkesk[..length], &seipd, &key), Err(Error::Damaged));
    }

    // At the border of each part of a long body, and one byte to each side.
    let (pkesk, seipd) = seal(&vec![b'x'; 200_000], false);
    for border in [65_538, 2 * 65_537 + 1, 3 * 65_537 + 1, seipd.len() - 16] {
        for length in [border - 1, border, border + 1] {
            assert_eq!(open(&pkesk, &seipd[..length], &key), Err(Error::Damaged));
        }
    }
}

#[test]
fn the_wrong_key_opens_nothing() {
    let (pkesk, seipd) = seal(TEXT, true);
    let stranger = secret(&generate(&[KeyType::MlKem768X25519, KeyType::X25519]));
    assert_eq!(open(&pkesk, &seipd, &stranger), Err(Error::WrongKey));

    // The right key, and the session key of another message.
    let (other, _) = seal(TEXT, false);
    assert_eq!(
        open(&other, &seipd, &secret(account())),
        Err(Error::Damaged)
    );
}

#[test]
fn a_recipient_without_a_name_is_tried_with_each_subkey() {
    let mut builder =
        MessageBuilder::from_bytes("", TEXT).seipd_v2(&mut random(), AES256, OCB, ChunkSize::C4KiB);
    let subkey = &account().to_public_key().public_subkeys[1];
    builder
        .encrypt_to_key_anonymous(&mut random(), subkey)
        .unwrap();
    let message = to_vec(builder);
    let (pkesk, seipd) = split(&message).unwrap();
    assert_eq!(open(pkesk, seipd, &secret(account())).unwrap(), TEXT);
    assert_eq!(
        open(pkesk, seipd, &only_subkey(account(), 0)),
        Err(Error::WrongKey)
    );
}

#[test]
fn another_cipher_or_mode_is_refused() {
    let length = seal(TEXT, false).0.len();
    for cipher in [SymmetricKeyAlgorithm::AES128, SymmetricKeyAlgorithm::AES192] {
        // The wrapped session key is as much shorter as the key itself.
        let length = length - (32 - cipher.key_size());
        assert_refused(&foreign(cipher, OCB), length, Error::Cipher);
    }
    for mode in [AeadAlgorithm::Eax, AeadAlgorithm::Gcm] {
        assert_refused(&foreign(AES256, mode), length, Error::Mode);
    }
    // The same message with the right two is read.
    assert!(split(&foreign(AES256, OCB)).is_ok());
}

#[test]
fn another_version_is_refused() {
    let mut builder = MessageBuilder::from_bytes("", TEXT).seipd_v1(&mut random(), AES256);
    builder
        .encrypt_to_key(&mut random(), &account().to_public_key().public_subkeys[0])
        .unwrap();
    let version_3 = to_vec(builder);
    let (pkesk, seipd) = seal(TEXT, false);
    assert_eq!(split(&version_3).unwrap_err(), Error::SessionKeyVersion);
    let key = secret(account());
    assert_eq!(
        open(&version_3, &seipd, &key),
        Err(Error::SessionKeyVersion)
    );

    // The version is the first byte after the header: a tag and two length bytes, or a tag and one.
    let mut unknown = pkesk.clone();
    unknown[3] = 7;
    let length = unknown.len();
    assert_refused(
        &[&unknown[..], &seipd].concat(),
        length,
        Error::SessionKeyVersion,
    );
    for version in [1, 3] {
        let mut body = seipd.clone();
        body[2] = version;
        assert_refused(&[&pkesk[..], &body].concat(), length, Error::BodyVersion);
    }
}

#[test]
fn a_session_key_for_another_algorithm_is_refused() {
    let stranger = generate(&[KeyType::X448]).to_public_key();
    let packet = PublicKeyEncryptedSessionKey::from_session_key_v6(
        &mut random(),
        &[7; 32][..].into(),
        &stranger.public_subkeys[0],
        false,
    )
    .unwrap();
    let pkesk = bytes(&packet);
    let message = [&pkesk[..], &seal(TEXT, false).1].concat();
    assert_refused(&message, pkesk.len(), Error::SessionKeyAlgorithm);
}

#[test]
fn only_session_keys_and_one_body_stand_at_the_top() {
    let (pkesk, seipd) = seal(TEXT, false);
    let key = secret(account());

    assert_eq!(split(&seipd).unwrap_err(), Error::NoSessionKey);
    assert_eq!(open(&[], &seipd, &key), Err(Error::NoSessionKey));
    assert_eq!(split(&[]).unwrap_err(), Error::Damaged);
    assert_eq!(split(&pkesk).unwrap_err(), Error::Damaged);

    let before = [MARKER, &pkesk, &seipd].concat();
    assert_refused(&before, MARKER.len() + pkesk.len(), Error::UnexpectedPacket);
    let between = [&pkesk[..], MARKER, &seipd].concat();
    assert_refused(&between, pkesk.len(), Error::UnexpectedPacket);
    for extra in [MARKER, &seipd, &pkesk, &[0]] {
        let after = [&pkesk[..], &seipd, extra].concat();
        assert_refused(&after, pkesk.len(), Error::UnexpectedPacket);
    }

    let mut builder =
        MessageBuilder::from_bytes("", TEXT).seipd_v2(&mut random(), AES256, OCB, ChunkSize::C4KiB);
    let s2k = StringToKey::new_iterated(&mut random(), pgp::crypto::hash::HashAlgorithm::Sha256, 1);
    builder
        .encrypt_with_password(&mut random(), s2k, &"x".into())
        .unwrap();
    assert_eq!(
        split(&to_vec(builder)).unwrap_err(),
        Error::UnexpectedPacket
    );
}

#[test]
fn trailing_bytes_in_a_session_key_packet_are_refused() {
    let (pkesk, seipd) = seal(TEXT, false);
    // Two length bytes: 192 + (first - 192) * 256 + second.
    let mut longer = pkesk;
    longer[2] += 1;
    longer.push(0);
    assert!(open(&longer, &seipd, &secret(account())).is_err());
}

#[test]
fn the_contents_are_one_literal_packet() {
    let key = secret(account());
    let try_contents = |contents: &[u8]| {
        let (pkesk, seipd) = with_contents(contents);
        open(&pkesk, &seipd, &key)
    };
    let literal = literal();
    let padding = bytes(&Padding::new(&mut random(), PacketHeaderVersion::New, 300).unwrap());

    assert_eq!(try_contents(&literal).unwrap(), TEXT);
    for contents in [
        [&literal[..], &padding].concat(),
        [&padding[..], &literal].concat(),
        [MARKER, &literal].concat(),
    ] {
        assert_eq!(try_contents(&contents).unwrap(), TEXT);
    }

    assert_eq!(try_contents(&[]), Err(Error::Damaged));
    assert_eq!(try_contents(&padding), Err(Error::Damaged));
    assert_eq!(
        try_contents(&literal[..literal.len() - 1]),
        Err(Error::Damaged)
    );
    assert_eq!(try_contents(&literal[..1]), Err(Error::Damaged));
    // A literal packet of two bytes ends inside its own header.
    assert_eq!(try_contents(&[0xCB, 2, b'b', 0]), Err(Error::Damaged));
    let twice = [&literal[..], &literal].concat();
    assert_eq!(try_contents(&twice), Err(Error::UnexpectedPacket));

    let mut compressed = MessageBuilder::from_bytes("", TEXT);
    compressed.compression(CompressionAlgorithm::ZLIB);
    assert_eq!(
        try_contents(&to_vec(compressed)),
        Err(Error::UnexpectedPacket)
    );
    let (pkesk, seipd) = seal(TEXT, false);
    let nested = [pkesk, seipd].concat();
    assert_eq!(try_contents(&nested), Err(Error::UnexpectedPacket));
}

#[test]
fn a_certificate_without_the_subkey_is_an_error() {
    use inkfold_pgp::Subkey;
    let seal = |subkeys: &[KeyType], compat| {
        let mut out = Vec::new();
        let sealed = seal_message(&certificate(&generate(subkeys)), compat, TEXT, &mut out);
        assert!(sealed.is_ok() || out.is_empty());
        sealed.map(|_| ())
    };
    let (new, old) = (KeyType::MlKem768X25519, KeyType::X25519);
    let no = |kind| Err(Error::NoSubkey(kind));
    assert_eq!(
        seal(std::slice::from_ref(&old), false),
        no(Subkey::MlKem768X25519)
    );
    assert_eq!(
        seal(std::slice::from_ref(&old), true),
        no(Subkey::MlKem768X25519)
    );
    assert_eq!(seal(std::slice::from_ref(&new), true), no(Subkey::X25519));
    assert_eq!(seal(&[], false), no(Subkey::MlKem768X25519));
    assert_eq!(seal(std::slice::from_ref(&new), false), Ok(()));
    assert_eq!(seal(&[new, old], true), Ok(()));
}

#[test]
fn inv_5_every_limit_of_the_budget_holds() {
    let (pkesk, seipd) = seal(TEXT, false);
    let message = [&pkesk[..], &seipd].concat();
    let key = secret(account());
    let length = message.len() as u64;
    let split_with = |bytes, packets, depth| {
        split_pkesk(
            &message,
            &mut Budget {
                bytes,
                packets,
                depth,
            },
        )
        .map(|_| ())
    };
    let open_with = |bytes, packets, depth| {
        let mut left = Budget {
            bytes,
            packets,
            depth,
        };
        open_message(&pkesk, &seipd[..], &key, &mut Vec::new(), &mut left).map(|()| left)
    };

    assert_eq!(split_with(length, 2, 1), Ok(()));
    assert_eq!(split_with(length - 1, 2, 1), Err(Error::BytesSpent));
    assert_eq!(split_with(length, 1, 1), Err(Error::PacketsSpent));
    assert_eq!(split_with(length, 2, 0), Err(Error::DepthSpent));

    // One session-key packet, one body, one literal packet inside it.
    let nothing_left = Budget {
        bytes: 0,
        packets: 0,
        depth: 2,
    };
    assert_eq!(open_with(length, 3, 2), Ok(nothing_left));
    assert_eq!(open_with(length - 1, 3, 2), Err(Error::BytesSpent));
    assert_eq!(
        open_with(pkesk.len() as u64 - 1, 3, 2),
        Err(Error::BytesSpent)
    );
    assert_eq!(open_with(length, 2, 2), Err(Error::PacketsSpent));
    assert_eq!(open_with(length, 0, 2), Err(Error::PacketsSpent));
    assert_eq!(open_with(length, 3, 1), Err(Error::DepthSpent));
}

struct Broken;

impl Read for Broken {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::ErrorKind::TimedOut.into())
    }
}

impl Write for Broken {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::ErrorKind::StorageFull.into())
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(io::ErrorKind::StorageFull.into())
    }
}

/// Takes the bytes and fails when they should reach the disk.
struct BrokenFlush;

impl Write for BrokenFlush {
    fn write(&mut self, part: &[u8]) -> io::Result<usize> {
        Ok(part.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Broken.flush()
    }
}

#[test]
fn a_reader_or_writer_that_fails_is_reported() {
    let to = certificate(account());
    let read = Err(Error::Io(io::ErrorKind::TimedOut));
    let write = Err(Error::Io(io::ErrorKind::StorageFull));
    let sealed = |result: Result<Vec<u8>, Error>| result.map(|_| ());
    assert_eq!(
        sealed(seal_message(
            &to,
            false,
            TEXT.chain(Broken),
            &mut Vec::new()
        )),
        read
    );
    assert_eq!(sealed(seal_message(&to, false, TEXT, &mut Broken)), write);
    assert_eq!(
        sealed(seal_message(&to, false, TEXT, &mut BrokenFlush)),
        write
    );

    let (pkesk, seipd) = seal(TEXT, false);
    let key = secret(account());
    let half = seipd[..seipd.len() / 2].chain(Broken);
    assert_eq!(
        open_message(&pkesk, half, &key, &mut Vec::new(), &mut budget()),
        read
    );
    assert_eq!(
        open_message(&pkesk, &seipd[..], &key, &mut Broken, &mut budget()),
        write
    );
    assert_eq!(
        open_message(&pkesk, &seipd[..], &key, &mut BrokenFlush, &mut budget()),
        write
    );
}

#[test]
fn an_error_says_what_was_refused() {
    use inkfold_pgp::Subkey;
    let texts = [
        Error::Cipher,
        Error::Mode,
        Error::Io(io::ErrorKind::TimedOut),
        Error::NoSubkey(Subkey::X25519),
        Error::NoSubkey(Subkey::MlKem768X25519),
    ]
    .map(|error| error.to_string());
    for (text, part) in texts
        .iter()
        .zip(["AES-256", "OCB", "timed out", "X25519", "ML-KEM"])
    {
        assert!(text.contains(part), "{text}");
    }
}
