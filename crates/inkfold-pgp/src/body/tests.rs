//! Tests of card T05c that hand in the key, the salt or the pad. The numbers are those of SCR-138.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};

use pgp::composed::{EncryptionCaps, KeyType, SecretKeyParamsBuilder, SubkeyParamsBuilder};
use pgp::packet::StreamDecryptor;
use pgp::ser::Serialize;
use pgp::types::KeyVersion;
use sha2::{Digest, Sha256};

use super::*;
use crate::{Budget, SecretKey, open_message};

fn budget() -> Budget {
    Budget {
        bytes: 1 << 30,
        packets: 100,
        depth: 2,
    }
}

/// A disposable account, made once.
fn account() -> &'static (Certificate, SecretKey) {
    static ACCOUNT: std::sync::OnceLock<(Certificate, SecretKey)> = std::sync::OnceLock::new();
    ACCOUNT.get_or_init(|| {
        let mut random = UnwrapErr(SysRng);
        let subkey = SubkeyParamsBuilder::default()
            .version(KeyVersion::V6)
            .key_type(KeyType::MlKem768X25519)
            .can_encrypt(EncryptionCaps::All)
            .build()
            .unwrap();
        let key = SecretKeyParamsBuilder::default()
            .version(KeyVersion::V6)
            .key_type(KeyType::Ed25519)
            .can_certify(true)
            .can_sign(true)
            .subkeys(vec![subkey])
            .build()
            .unwrap()
            .generate(&mut random)
            .unwrap();
        let public = key.to_public_key().to_bytes().unwrap();
        (
            Certificate::from_bytes(&public, &mut budget()).unwrap(),
            SecretKey::from_bytes(&key.to_bytes().unwrap(), &mut budget()).unwrap(),
        )
    })
}

/// The key `00` to `1f` of the examples.
fn key() -> Key {
    Key::new(counting(0))
}

/// The salt `20` to `3f` of the examples.
fn salt() -> [u8; 32] {
    counting(32)
}

fn counting(from: u8) -> [u8; 32] {
    let mut next = from;
    [(); 32].map(|()| {
        next += 1;
        next - 1
    })
}

/// The pad of the examples: SHA-256 of a counter from 0, joined and cut.
fn counter_pad() -> PadSource {
    let mut counter = 0u32;
    let mut left = Vec::new();
    Box::new(move |out| {
        while left.len() < out.len() {
            left.extend_from_slice(&Sha256::digest(counter.to_be_bytes()));
            counter += 1;
        }
        out.copy_from_slice(&left[..out.len()]);
        left.drain(..out.len());
        Ok(())
    })
}

fn failing_pad() -> PadSource {
    Box::new(|_| Err(Error::RandomSource))
}

fn prepared(message: usize, body: u64, draw: PadSource) -> PreparedBody {
    let message = message as u64;
    let pad = pad_of(message, body).unwrap();
    let subkey = account().0.subkey(Subkey::MlKem768X25519).unwrap();
    let lengths = Lengths { message, body, pad };
    PreparedBody::new(&[subkey], lengths, &key(), salt(), draw).unwrap()
}

/// Pushes `message` in pieces of `piece` bytes and checks the bound of each call (C3).
fn pushed(prepared: PreparedBody, message: &[u8], piece: usize) -> Result<Vec<u8>, Error> {
    let mut writer = prepared.writer()?;
    let mut body = Vec::new();
    for part in message.chunks(piece) {
        let before = body.len();
        writer = writer.write(part, &mut body)?;
        let bound = 42 + SEALED * (PLAIN - 1 + part.len()).div_euclid(PLAIN);
        assert!(body.len() - before <= bound, "write of {}", part.len());
    }
    let mut tail = Some(writer.end()?);
    while let Some(next) = tail {
        let before = body.len();
        tail = next.next(&mut body)?;
        let bound = SEALED + 16 + if before == 0 { 42 } else { 0 };
        assert!(body.len() - before <= bound, "next");
    }
    Ok(body)
}

fn opened(pkesk: &[u8], body: &[u8]) -> Result<Vec<u8>, Error> {
    let mut message = Vec::new();
    open_message(pkesk, body, &account().1, &mut message, &mut budget())?;
    Ok(message)
}

fn inside(body: &[u8]) -> Vec<u8> {
    let salt = body[10..42].try_into().unwrap();
    let mut plain =
        StreamDecryptor::v2(CIPHER, MODE, CHUNK, &salt, key().as_slice(), &body[42..]).unwrap();
    let mut out = Vec::new();
    plain.read_to_end(&mut out).unwrap();
    out
}

fn hex(bytes: &[u8]) -> String {
    let mut hex = String::new();
    for byte in Sha256::digest(bytes) {
        write!(hex, "{byte:02x}").unwrap();
    }
    hex
}

struct Example {
    message: Vec<u8>,
    body: u64,
    literal: [u8; 12],
    padding: [u8; 6],
    head: [u8; 10],
    inside: &'static str,
    sealed: &'static str,
}

fn examples() -> [Example; 4] {
    let literal = |a, b, c, d| [0xcb, 0xff, a, b, c, d, 0x62, 0, 0, 0, 0, 0];
    let head = |a, b, c, d| [0xd2, 0xff, a, b, c, d, 2, 9, 2, 0x0a];
    [
        Example {
            message: b"Subject: hi\r\n\r\nhello\r\n".to_vec(),
            body: 4096,
            literal: literal(0, 0, 0, 0x1c),
            padding: [0xd5, 0xff, 0, 0, 0x0f, 0x8e],
            head: head(0, 0, 0x0f, 0xfa),
            inside: "65be9342a52f87067434f349009d06524dd4522b9a84aa5c72625f9ba7ac2dda",
            sealed: "d1cbbe25f44b3529cb798b4fb067e4c029b743330b2a7857cd797c2ac136c7b5",
        },
        Example {
            message: vec![b'x'; 4004],
            body: 4096,
            literal: literal(0, 0, 0x0f, 0xaa),
            padding: [0xd5, 0xff, 0, 0, 0, 0],
            head: head(0, 0, 0x0f, 0xfa),
            inside: "5017360b40538fc5b343f70d910bc79285b2caae96baf50251ae8a3ea6ea0d0d",
            sealed: "cf85f0080e860da773bcf35bb1614d55175fbbdd4e2b1376439cf62e60957199",
        },
        Example {
            message: vec![b'x'; 4005],
            body: 16_384,
            literal: literal(0, 0, 0x0f, 0xab),
            padding: [0xd5, 0xff, 0, 0, 0x2f, 0xff],
            head: head(0, 0, 0x3f, 0xfa),
            inside: "409cc7158422cb8903c72342e9ed01383717108299924501feb6cd90f92801a8",
            sealed: "d5c3ee95fd6dbbd6fca22e0cd9e88bd8ecd947a3cde6dd5ffe190955a1c6d74a",
        },
        Example {
            message: vec![b'x'; 65_000],
            body: 65_536,
            literal: literal(0, 0, 0xfd, 0xee),
            padding: [0xd5, 0xff, 0, 0, 0x01, 0xbc],
            head: head(0, 0, 0xff, 0xfa),
            inside: "1c424d0809dc63310e26ddfae8be15633f3fd3805390fe77e7b5f5c218874d4a",
            sealed: "273afbf09b12126eeedf58914d0bd16ec209531cc5a532baca8f1fa15d9800ae",
        },
    ]
}

/// Tests 1 and 2, and C2 for the examples: every cut and the one call give the bytes of SCR-138.
#[test]
fn the_examples_come_out_byte_for_byte_and_open() {
    for example in examples() {
        let Example { message, body, .. } = &example;
        let seal = |piece| {
            let prepared = prepared(message.len(), *body, counter_pad());
            let pkesk = prepared.pkesk().to_vec();
            (pkesk, pushed(prepared, message, piece).unwrap())
        };
        let (pkesk, sealed) = seal(65_536);
        assert_eq!(sealed.len() as u64, *body);
        assert_eq!(sealed[..10], example.head);
        assert_eq!(sealed[10..42], salt());
        let inside = inside(&sealed);
        assert_eq!(inside[..12], example.literal);
        assert_eq!(inside[12 + message.len()..][..6], example.padding);
        assert_eq!(hex(&inside), example.inside);
        assert_eq!(hex(&sealed), example.sealed);
        assert_eq!(&opened(&pkesk, &sealed).unwrap(), message);

        for piece in [1, 65_535, 65_537] {
            assert!(seal(piece).1 == sealed, "pieces of {piece}");
        }
        let mut in_one_call = Vec::new();
        prepared(message.len(), *body, counter_pad())
            .write_body(&message[..], &mut in_one_call)
            .unwrap();
        assert!(in_one_call == sealed);
    }
}

/// C1: the session-key packets are there while no byte of the body is (SCR-056, test 10).
#[test]
fn pkesk_is_there_before_the_body() {
    let prepared = prepared(5, 4096, counter_pad());
    let (pkesk, mut body) = (prepared.pkesk().to_vec(), Vec::new());
    assert_ne!(pkesk, []);
    let writer = prepared.writer().unwrap();
    assert_eq!(body, []);
    let mut tail = Some(writer.write(b"hello", &mut body).unwrap().end().unwrap());
    while let Some(next) = tail {
        tail = next.next(&mut body).unwrap();
    }
    assert_eq!(opened(&pkesk, &body).unwrap(), b"hello");
}

/// C2: a message of several chunks, cut anywhere.
#[test]
fn where_a_piece_ends_changes_no_byte() {
    let message: Vec<u8> = (0..=250).cycle().take(200_000).collect();
    let seal = |piece| {
        let prepared = prepared(message.len(), 262_144, counter_pad());
        pushed(prepared, &message, piece).unwrap()
    };
    let sealed = seal(65_536);
    for piece in [1, 65_535, 65_537] {
        assert!(seal(piece) == sealed, "pieces of {piece}");
    }
    let mut in_one_call = Vec::new();
    prepared(message.len(), 262_144, counter_pad())
        .write_body(&message[..], &mut in_one_call)
        .unwrap();
    assert!(in_one_call == sealed);
}

/// C4: in the smallest body nothing of a pad is drawn.
#[test]
fn the_smallest_body_has_an_empty_pad() {
    for message in [0, 4004, 65_518] {
        let body = smallest_body(message).unwrap();
        assert_eq!(pad_of(message, body), Some(0));
        let text = vec![b'x'; usize::try_from(message).unwrap()];
        let prepared = prepared(text.len(), body, failing_pad());
        let pkesk = prepared.pkesk().to_vec();
        let sealed = pushed(prepared, &text, 65_536).unwrap();
        assert_eq!(sealed.len() as u64, body);
        assert!(opened(&pkesk, &sealed).unwrap() == text);
    }
}

/// Test 8, the pad half: a wrong length is told before anything of the pad is drawn.
#[test]
fn a_wrong_length_is_found_before_the_pad_is_drawn() {
    for (named, given) in [(0, 1), (22, 21), (22, 23), (4004, 4003), (4004, 4005)] {
        let prepared = prepared(named, 16_384, failing_pad());
        let result = pushed(prepared, &vec![b'x'; given], 65_536);
        assert_eq!(result, Err(Error::Length), "{named} named, {given} given");
    }
}

/// Test 9.
#[test]
fn a_pad_that_cannot_be_drawn_is_an_error() {
    let result = pushed(prepared(5, 4096, failing_pad()), b"hello", 5);
    assert_eq!(result, Err(Error::RandomSource));
    // Also when a part of the body is out already.
    let mut good = counter_pad();
    let mut calls = 0;
    let late: PadSource = Box::new(move |out| {
        calls += 1;
        if calls > 40 {
            return Err(Error::RandomSource);
        }
        good(out)
    });
    let text = b"MARKER-7f3a9c2e";
    let mut body = Vec::new();
    let writer = prepared(text.len(), 1 << 20, late).writer().unwrap();
    let mut tail = writer.write(text, &mut body).unwrap().end().unwrap();
    let result = loop {
        match tail.next(&mut body) {
            Ok(next) => tail = next.unwrap(),
            Err(error) => break error,
        }
    };
    assert_eq!(result, Error::RandomSource);
    // A part is out, and nothing of the text is readable in it.
    assert_ne!(body, []);
    assert!(!body.windows(text.len()).any(|part| part == text));
}

/// Refusal 6 of SCR-138: a body that has not exactly the length named is never a success.
#[test]
fn a_body_of_another_length_than_named_is_an_error() {
    let (message, body) = (5, 4096);
    let right = pad_of(message, body).unwrap();
    for pad in [right - 1, right + 1] {
        let subkey = account().0.subkey(Subkey::MlKem768X25519).unwrap();
        let lengths = Lengths { message, body, pad };
        let prepared =
            PreparedBody::new(&[subkey], lengths, &key(), salt(), counter_pad()).unwrap();
        let result = pushed(prepared, b"hello", 5);
        assert_eq!(result, Err(Error::Encrypt), "a pad of {pad}");
    }
}

/// Test 12: every byte of example A from the algorithms on is covered by the seal.
#[test]
fn a_changed_byte_of_an_example_is_damaged() {
    let [example, ..] = examples();
    let prepared = prepared(example.message.len(), example.body, counter_pad());
    let pkesk = prepared.pkesk().to_vec();
    let sealed = pushed(prepared, &example.message, 65_536).unwrap();
    for at in 10..sealed.len() {
        let mut changed = sealed.clone();
        changed[at] ^= 1;
        assert_eq!(opened(&pkesk, &changed), Err(Error::Damaged), "byte {at}");
    }
}

/// Test 11, the sealing half: what is taken of the message and the pad and not yet given out.
#[test]
fn inv_5_neither_the_message_nor_the_pad_is_held_whole() {
    const MESSAGE: u64 = 50 << 20;
    let drawn = std::sync::Arc::new(AtomicU64::new(0));
    let count = drawn.clone();
    let draw: PadSource = Box::new(move |out| {
        assert!(out.len() <= 4096);
        count.fetch_add(out.len() as u64, Ordering::Relaxed);
        out.fill(0);
        Ok(())
    });
    let mut writer = prepared(usize::try_from(MESSAGE).unwrap(), 64 << 20, draw)
        .writer()
        .unwrap();
    let (mut ready, mut given, mut taken, mut most) = (Vec::new(), 0u64, 0u64, 0u64);
    // The plaintext that stands in `given` bytes of body: without the header and the tags.
    let mut hand_on = |ready: &mut Vec<u8>, taken: u64| {
        given += ready.len() as u64;
        ready.clear();
        let chunks = given.saturating_sub(42);
        let plain = chunks - 16 * (chunks / SEALED as u64);
        most = most.max(taken.saturating_sub(plain));
    };
    let piece = vec![b'x'; 65_536];
    while taken < MESSAGE {
        writer = writer.write(&piece, &mut ready).unwrap();
        taken += piece.len() as u64;
        hand_on(&mut ready, taken + 12);
    }
    let mut tail = Some(writer.end().unwrap());
    while let Some(next) = tail {
        tail = next.next(&mut ready).unwrap();
        hand_on(&mut ready, MESSAGE + 18 + drawn.load(Ordering::Relaxed));
    }
    assert_eq!(given, 64 << 20);
    assert_eq!(
        drawn.load(Ordering::Relaxed),
        pad_of(MESSAGE, 64 << 20).unwrap()
    );
    println!("held: {most} sealing");
    assert!(most <= 256 << 10);
}
