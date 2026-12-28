//! One more packet at every place in a key, and key packets that hold the packets behind them. Whatever
//! is accepted must be kept whole by the library, and a revoked subkey must stay revoked.

use std::collections::HashSet;
use std::io::Read;

use inkfold_pgp::{Certificate, SecretKey, seal_message};
use pgp::composed::{Deserializable, SignedPublicKey, SignedSecretKey};
use pgp::packet::{PacketParser, SignatureType};
use pgp::ser::Serialize;
use pgp::types::{Fingerprint, KeyDetails};

use crate::keys::{
    both_forms, packet, revoke_primary_key, rotated_key, sign_subkey_of, with_header,
};
use crate::support::{MARKER, TEXT, budget, only_subkey, open};

/// The first byte, which holds the tag, and the body.
type Packet = (u8, Vec<u8>);

fn split(bytes: &[u8]) -> Vec<Packet> {
    let mut parser = PacketParser::new(bytes);
    let mut packets = Vec::new();
    while let Some(next) = parser.next_ref() {
        let mut next = next.unwrap();
        let tag = u8::from(next.packet_header().tag());
        let mut body = Vec::new();
        next.read_to_end(&mut body).unwrap();
        packets.push((0xC0 | tag, body));
    }
    packets
}

fn join(packets: &[Packet]) -> Vec<u8> {
    packets
        .iter()
        .flat_map(|(first, body)| packet(*first, body))
        .collect()
}

/// The old form of the header with an indeterminate length: the packet goes on to the end of the file.
fn endless((first, body): &Packet) -> Vec<u8> {
    [&[0x80 | (first & 0x0F) << 2 | 3], &body[..]].concat()
}

/// The inputs made from one form of a key.
fn inputs(key: &SignedSecretKey, packets: &[Packet]) -> Vec<Vec<u8>> {
    let sign =
        |typ, created, encrypts| with_header(&sign_subkey_of(key, 1, typ, created, encrypts));
    let mut odd = vec![
        MARKER.to_vec(),
        with_header(&revoke_primary_key(key)),
        sign(SignatureType::SubkeyRevocation, 1, true),
        sign(SignatureType::SubkeyBinding, 2_000_000_000, true),
        sign(SignatureType::SubkeyBinding, 2_000_000_000, false),
        packet(0xC2, &[]),
        // A user id, trust, a user attribute, padding, the unknown tags 30 and 60, and bytes that are no packet.
        packet(0xCD, b"b"),
        packet(0xCC, &[0]),
        packet(0xD1, &[1, 1]),
        packet(0xD5, &[0; 4]),
        packet(0xDE, &[0]),
        packet(0xFC, &[0]),
        vec![0],
        vec![0xC2, 0xFF, 0],
    ];
    for (index, one) in packets.iter().enumerate() {
        odd.push(join(&packets[index..=index]));
        odd.push(endless(one));
        // A subkey or a user id with its signature.
        odd.push(join(&packets[index..packets.len().min(index + 2)]));
        let mut older_version = one.clone();
        older_version.1[0] = 4;
        odd.push(join(&[older_version]));
        let mut left_over = one.clone();
        left_over.1.push(0);
        odd.push(join(&[left_over]));
    }
    let mut inputs = Vec::new();
    for at in 0..=packets.len() {
        let (before, after) = (join(&packets[..at]), join(&packets[at..]));
        inputs.extend(odd.iter().map(|odd| [&before, &odd[..], &after].concat()));
    }
    // A packet whose length also covers those behind it, up to each later one.
    for first in 0..packets.len() {
        let before = join(&packets[..first]);
        inputs.push(
            [
                before.clone(),
                endless(&packets[first]),
                join(&packets[first + 1..]),
            ]
            .concat(),
        );
        for end in first + 2..=packets.len() {
            let (tag, body) = &packets[first];
            let body = [&body[..], &join(&packets[first + 1..end])].concat();
            inputs.push([before.clone(), packet(*tag, &body), join(&packets[end..])].concat());
        }
    }
    inputs
}

/// The library kept every packet, in whatever order, and no subkey stands twice.
fn assert_kept(
    number: usize,
    input: &[u8],
    kept: &[u8],
    mut subkeys: impl Iterator<Item = Fingerprint>,
) {
    let [mut given, mut kept] = [input, kept].map(split);
    given.sort();
    kept.sort();
    assert!(
        given == kept,
        "a packet was dropped or changed: input {number}"
    );
    let mut seen = HashSet::new();
    assert!(
        subkeys.all(|fingerprint| seen.insert(fingerprint)),
        "a subkey twice: input {number}"
    );
}

#[test]
fn nothing_in_an_accepted_key_is_dropped_and_a_revoked_subkey_stays_revoked() {
    let mut key = rotated_key();
    let revoked = only_subkey(&key, 1);
    let revocation = sign_subkey_of(&key, 1, SignatureType::SubkeyRevocation, 1, true);
    key.secret_subkeys[1].signatures.push(revocation);
    let [certificate, secret] = both_forms(&key).map(|bytes| split(&bytes));

    let mut accepted = [0, 0];
    for (number, input) in inputs(&key, &certificate).into_iter().enumerate() {
        let Ok(certificate) = Certificate::from_bytes(&input, &mut budget()) else {
            continue;
        };
        accepted[0] += 1;
        let kept = SignedPublicKey::from_bytes(&input[..]).unwrap();
        assert_kept(
            number,
            &input,
            &kept.to_bytes().unwrap(),
            kept.public_subkeys.iter().map(KeyDetails::fingerprint),
        );
        let mut seipd = Vec::new();
        if let Ok(pkesk) = seal_message(&certificate, false, TEXT, &mut seipd) {
            let opened = open(&pkesk, &seipd, &revoked);
            assert!(
                opened.is_err(),
                "sealed to the revoked subkey: input {number}"
            );
        }
    }
    for (number, input) in inputs(&key, &secret).into_iter().enumerate() {
        if SecretKey::from_bytes(&input, &mut budget()).is_ok() {
            accepted[1] += 1;
            let kept = SignedSecretKey::from_bytes(&input[..]).unwrap();
            assert_kept(
                number,
                &input,
                &kept.to_bytes().unwrap(),
                kept.secret_subkeys
                    .iter()
                    .map(|subkey| subkey.fingerprint()),
            );
        }
    }
    // A sweep that accepts nothing shows nothing. The keys are random, but not what is accepted.
    assert_eq!(accepted, [32, 52]);
}
