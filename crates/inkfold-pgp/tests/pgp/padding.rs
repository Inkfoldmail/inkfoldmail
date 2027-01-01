//! A body of exactly the length named (card T05c). The numbers are those of SCR-138; they stand here as
//! literals.

use std::io::{self, Read, Write};

use inkfold_pgp::{Error, open_message, seal_message, smallest_body};
use pgp::crypto::aead::{AeadAlgorithm, ChunkSize};
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::packet::{Packet, PacketParser, StreamDecryptor};
use pgp::types::{DecryptionKey, EskType, Password};
use proptest::collection::vec;
use proptest::prelude::*;

use crate::support::{account, budget, certificate, generate, open, seal_into, secret, smallest};

const SIZES: [u64; 8] = [
    4_096, 16_384, 65_536, 262_144, 1_048_576, 4_194_304, 16_777_216, 67_108_864,
];
/// The longest message of each of the first four buckets.
const LONGEST: [u64; 4] = [4_004, 16_292, 65_444, 262_004];
const MARKED: &[u8] = b"MARKER-7f3a9c2e MARKER-7f3a9c2e MARKER-7f3a9c2e";

fn to_account(text: &[u8], body: u64) -> (Vec<u8>, Vec<u8>) {
    seal_into(&certificate(account()), false, text, body).unwrap()
}

/// What stands in a body, opened with the library and not with this crate: the session key, the salt and
/// the plaintext.
fn inside(pkesk: &[u8], seipd: &[u8]) -> (Vec<u8>, [u8; 32], Vec<u8>) {
    let packets: Vec<_> = PacketParser::new(pkesk).map(Result::unwrap).collect();
    let Some(Packet::PublicKeyEncryptedSessionKey(first)) = packets.first() else {
        panic!("no session-key packet");
    };
    let subkey = &account().secret_subkeys[0];
    let session = subkey
        .key
        .decrypt(&Password::empty(), first.values().unwrap(), EskType::V6)
        .unwrap()
        .unwrap();
    let pgp::composed::PlainSessionKey::V6 { ref key } = session else {
        panic!("not version 6");
    };
    let salt = seipd[10..42].try_into().unwrap();
    let mut plain = Vec::new();
    StreamDecryptor::v2(
        SymmetricKeyAlgorithm::AES256,
        AeadAlgorithm::Ocb,
        ChunkSize::C64KiB,
        &salt,
        key.as_ref(),
        &seipd[42..],
    )
    .unwrap()
    .read_to_end(&mut plain)
    .unwrap();
    (key.as_ref().to_vec(), salt, plain)
}

/// Seals `length` bytes into a body of `body` bytes, and opens it.
fn sealed_and_opened(length: u64, body: u64) {
    let text: Vec<u8> = (0..=250)
        .cycle()
        .take(usize::try_from(length).unwrap())
        .collect();
    let (pkesk, seipd) = to_account(&text, body);
    assert_eq!(seipd.len() as u64, body, "{length} bytes");
    let opened = open(&pkesk, &seipd, &secret(account())).unwrap();
    assert!(opened == text, "{length} bytes in {body}");
}

/// Tests 3 and 16, this crate's half: the longest message of each bucket has the bucket's size as its
/// smallest body, and one byte more has not.
#[test]
fn smallest_body_at_the_longest_messages() {
    let longest = [
        4_004, 16_292, 65_444, 262_004, 1_048_244, 4_193_204, 16_773_044, 67_092_404,
    ];
    for (message, size) in longest.into_iter().zip(SIZES) {
        assert_eq!(smallest_body(message), Some(size));
        assert!(smallest_body(message + 1).unwrap() > size);
    }
    assert_eq!(smallest_body(0), Some(92));
    assert_eq!(smallest_body(u64::MAX), None);
}

/// Test 3, sealed: a body of each of the eight sizes is sealed and opened, with its longest message.
/// One byte more than the longest of buckets 4 and 5 goes into buckets 5 and 6.
#[test]
fn a_body_of_each_size_is_sealed_and_opened() {
    for (length, body) in [
        (4_004, 4_096),
        (16_292, 16_384),
        (65_444, 65_536),
        (262_004, 262_144),
        (1_048_244, 1_048_576),
        (1_048_245, 4_194_304),
        (4_193_204, 4_194_304),
        (4_193_205, 16_777_216),
        (16_773_044, 16_777_216),
        (67_092_404, 67_108_864),
    ] {
        sealed_and_opened(length, body);
    }
}

/// Test 4: each length near the end of one chunk and the edges of the small buckets, into the bucket
/// and into the smallest body.
#[test]
fn every_length_around_a_chunk_has_exactly_the_length_named() {
    let lengths: Vec<u64> = [0, 1]
        .into_iter()
        .chain(65_218..=65_818)
        .chain(LONGEST.into_iter().flat_map(|edge| [edge, edge + 1]))
        .collect();
    // Over a thousand sealings, so on a few threads.
    std::thread::scope(|scope| {
        for part in lengths.chunks(lengths.len().div_ceil(4)) {
            scope.spawn(move || {
                for &length in part {
                    let least = smallest_body(length).unwrap();
                    let bucket = SIZES.into_iter().find(|&size| least <= size).unwrap();
                    sealed_and_opened(length, bucket);
                    sealed_and_opened(length, least);
                }
            });
        }
    });
}

/// Test 5: Padding packets of 194, 8,387, 8,388 and 8,389 bytes, which no shortest header gives.
#[test]
fn a_pad_of_any_length_fits() {
    for (length, body, padding) in [
        (3_816, 4_096, 194),
        (7_911, 16_384, 8_387),
        (7_910, 16_384, 8_388),
        (7_909, 16_384, 8_389),
    ] {
        let text = vec![b'x'; length];
        let (pkesk, seipd) = to_account(&text, body);
        assert_eq!(open(&pkesk, &seipd, &secret(account())).unwrap(), text);
        let (_, _, plain) = inside(&pkesk, &seipd);
        let pad = &plain[12 + length..];
        assert_eq!(pad.len(), padding);
        assert_eq!(pad[..2], [0xd5, 0xff]);
        assert_eq!(pad[2..6], u32::try_from(padding - 6).unwrap().to_be_bytes());
    }
}

/// Test 6: a length that no body has is refused.
#[test]
fn a_length_that_no_body_has_is_refused() {
    let to = certificate(account());
    let step = |body| seal_message(&to, false, 0, body).map(|_| ());
    for body in [0, 57, 58, 91, 65_611, 65_626, 4_294_967_302, u64::MAX] {
        assert_eq!(step(body), Err(Error::Target), "{body}");
    }
    for body in [92, 65_610, 65_627] {
        sealed_and_opened(0, body);
    }
    // The largest that the 5-octet length can say is a body; the next one is not (above).
    assert_eq!(step(4_294_967_301), Ok(()));
}

/// Test 7: the target is looked at before the certificate.
#[test]
fn a_message_too_long_is_refused_before_the_certificate() {
    let only_x25519 = certificate(&generate(&[pgp::composed::KeyType::X25519]));
    let step = |length| seal_message(&only_x25519, false, length, 4_096).map(|_| ());
    assert_eq!(step(4_005), Err(Error::Target));
    assert!(matches!(step(4_004), Err(Error::NoSubkey(_))));
}

/// Test 8, the length half.
#[test]
fn a_message_of_another_length_is_an_error() {
    let to = certificate(account());
    for (named, given) in [(0, 1), (22, 21), (22, 23), (4_004, 4_003), (4_004, 4_005)] {
        let prepared = seal_message(&to, false, named, 16_384).unwrap();
        let result = prepared.write_body(&vec![b'x'; given][..], &mut Vec::new());
        assert_eq!(result, Err(Error::Length), "{named} named, {given} given");

        let writer = seal_message(&to, false, named, 16_384)
            .unwrap()
            .writer()
            .unwrap();
        let ended = writer
            .write(&vec![b'x'; given], &mut Vec::new())
            .and_then(|writer| writer.end().map(|_| ()));
        assert_eq!(ended, Err(Error::Length));
    }
}

/// Test 10.
#[test]
fn two_seals_of_one_message_share_no_random_value() {
    let text = b"the same text";
    let [first, second] = [(); 2].map(|()| {
        let (pkesk, seipd) = to_account(text, 4_096);
        inside(&pkesk, &seipd)
    });
    assert_ne!(first.0, second.0, "session key");
    assert_ne!(first.1, second.1, "salt");
    let pad = 12 + text.len() + 6;
    assert_ne!(first.2[pad..], second.2[pad..], "pad");
}

/// Test 14.
#[test]
fn the_recipients_do_not_change_the_length_of_the_body() {
    let to = certificate(account());
    for compat_x25519 in [false, true] {
        let (_, seipd) = seal_into(&to, compat_x25519, b"text", 4_096).unwrap();
        assert_eq!(seipd.len(), 4_096);
    }
}

/// Test 17.
#[test]
fn inv_7_the_new_errors_say_nothing_of_the_message() {
    assert_eq!(
        format!("{:?} {:?}", Error::Target, Error::Length),
        "Target Length"
    );
    for error in [Error::Target, Error::Length] {
        let text = error.to_string();
        assert!(!text.chars().any(|c| c.is_ascii_digit()), "{text}");
        assert!(!text.contains("MARKER"), "{text}");
    }
}

/// Takes `room` bytes, keeps them, and then fails.
struct Full {
    taken: Vec<u8>,
    room: usize,
}

impl Write for Full {
    fn write(&mut self, part: &[u8]) -> io::Result<usize> {
        let now = part.len().min(self.room - self.taken.len());
        if now == 0 {
            return Err(io::ErrorKind::StorageFull.into());
        }
        self.taken.extend_from_slice(&part[..now]);
        Ok(now)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Broken;

impl Read for Broken {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::ErrorKind::TimedOut.into())
    }
}

/// Test 18 (a pad that cannot be drawn is the unit test's). Whatever fails after the first byte, no
/// readable text of the message is in what was given out.
#[test]
fn inv_1_a_failure_gives_out_no_text() {
    let text = MARKED.repeat(3_000);
    let length = text.len() as u64;
    let prepared = || {
        let to = certificate(account());
        seal_message(&to, false, length, 262_144).unwrap()
    };
    let clean = |out: &[u8]| {
        assert_ne!(out, []);
        assert!(!out.windows(15).any(|part| part == &MARKED[..15]));
    };

    for (given, error) in [
        (&text[..text.len() - 1], Error::Length),
        (&[&text[..], b"x"].concat(), Error::Length),
    ] {
        let mut out = Vec::new();
        assert_eq!(prepared().write_body(given, &mut out), Err(error));
        clean(&out);
    }

    let mut out = Vec::new();
    let half = text[..text.len() - 1].chain(Broken);
    let failed = Err(Error::Io(io::ErrorKind::TimedOut));
    assert_eq!(prepared().write_body(half, &mut out), failed);
    clean(&out);

    let mut out = Full {
        taken: Vec::new(),
        room: 100_000,
    };
    let failed = Err(Error::Io(io::ErrorKind::StorageFull));
    assert_eq!(prepared().write_body(&text[..], &mut out), failed);
    clean(&out.taken);
}

/// Test 13: the reader checks neither the pad nor where a Padding packet stands.
#[test]
fn a_reader_checks_no_pad() {
    use pgp::packet::{PacketTrait, PublicKeyEncryptedSessionKey, SymEncryptedProtectedData};
    let session_key = [7; 32];
    let mut pkesk = Vec::new();
    PublicKeyEncryptedSessionKey::from_session_key_v6(
        &mut crate::support::random(),
        &session_key[..].into(),
        &account().to_public_key().public_subkeys[0],
        false,
    )
    .unwrap()
    .to_writer_with_header(&mut pkesk)
    .unwrap();
    let zeros = [0xd5, 0xff, 0, 0, 0, 3, 0, 0, 0];
    let literal = [0xcb, 0xff, 0, 0, 0, 7, b'b', 0, 0, 0, 0, 0, b'a'];
    for contents in [
        [&literal[..], &zeros].concat(),
        [&literal[..], &zeros, &zeros].concat(),
        [&zeros[..], &literal].concat(),
    ] {
        let body = SymEncryptedProtectedData::encrypt_seipdv2(
            &mut crate::support::random(),
            SymmetricKeyAlgorithm::AES256,
            AeadAlgorithm::Ocb,
            ChunkSize::C64KiB,
            &session_key,
            &contents[..],
        )
        .unwrap();
        let mut seipd = Vec::new();
        body.to_writer_with_header(&mut seipd).unwrap();
        let mut text = Vec::new();
        open_message(
            &pkesk,
            &seipd[..],
            &secret(account()),
            &mut text,
            &mut budget(),
        )
        .unwrap();
        assert_eq!(text, b"a");
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    /// Test 16, this crate's half.
    #[test]
    fn any_message_has_exactly_the_length_named(text in vec(any::<u8>(), 0..300_000)) {
        let least = smallest(&text);
        for body in [least, SIZES.into_iter().find(|&size| least <= size).unwrap()] {
            let (pkesk, seipd) = to_account(&text, body);
            prop_assert!(seipd.len() as u64 == body);
            prop_assert!(open(&pkesk, &seipd, &secret(account())).unwrap() == text);
        }
    }
}

/// A reader whose every other call is interrupted, which is not a failure.
struct Interrupted<'a> {
    text: &'a [u8],
    now: bool,
}

impl Read for Interrupted<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.now = !self.now;
        if self.now {
            return Err(io::ErrorKind::Interrupted.into());
        }
        self.text.read(out)
    }
}

#[test]
fn an_interrupted_read_is_tried_again() {
    let prepared = seal_message(&certificate(account()), false, 4, 4_096).unwrap();
    let pkesk = prepared.pkesk().to_vec();
    let mut seipd = Vec::new();
    let message = Interrupted {
        text: b"text",
        now: false,
    };
    prepared.write_body(message, &mut seipd).unwrap();
    assert_eq!(open(&pkesk, &seipd, &secret(account())).unwrap(), b"text");
}
