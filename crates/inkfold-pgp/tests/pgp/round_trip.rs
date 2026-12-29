use inkfold_pgp::split_pkesk;
use pgp::composed::Message;
use pgp::packet::{Packet, PacketParser, SymEncryptedProtectedDataConfig};
use pgp::types::{KeyDetails, Password};

use crate::support::{TEXT, account, budget, only_subkey, open, seal, secret};

#[test]
fn one_recipient() {
    let (pkesk, seipd) = seal(TEXT, false);
    assert_eq!(open(&pkesk, &seipd, &secret(account())).unwrap(), TEXT);
    // The X25519 subkey was not asked for, so it does not open the message.
    assert!(open(&pkesk, &seipd, &only_subkey(account(), 1)).is_err());
}

#[test]
fn both_subkeys_each_open_alone() {
    let (pkesk, seipd) = seal(TEXT, true);
    for index in [0, 1] {
        let key = only_subkey(account(), index);
        assert_eq!(open(&pkesk, &seipd, &key).unwrap(), TEXT);
    }
}

#[test]
fn split_parts_join_to_the_same_message() {
    for compat_x25519 in [false, true] {
        let (pkesk, seipd) = seal(TEXT, compat_x25519);
        let message = [&pkesk[..], &seipd].concat();
        let mut left = budget();
        let parts = split_pkesk(&message, &mut left).unwrap();
        assert_eq!(parts, (&pkesk[..], &seipd[..]));
        assert_eq!(left.bytes, budget().bytes - message.len() as u64);
        assert_eq!(
            left.packets,
            budget().packets - 2 - u32::from(compat_x25519)
        );
    }
}

/// The library reads the joined parts by itself, in exactly the format of B5.2.
#[test]
fn the_joined_parts_are_a_standard_message() {
    let (pkesk, seipd) = seal(TEXT, true);
    let message = [pkesk, seipd].concat();

    let packets: Vec<_> = PacketParser::new(&message[..])
        .map(Result::unwrap)
        .collect();
    let [
        Packet::PublicKeyEncryptedSessionKey(first),
        Packet::PublicKeyEncryptedSessionKey(second),
        Packet::SymEncryptedProtectedData(body),
    ] = &packets[..]
    else {
        panic!("not the three packets");
    };
    for (packet, subkey) in [first, second].into_iter().zip(&account().secret_subkeys) {
        assert_eq!(packet.fingerprint().unwrap(), Some(&subkey.fingerprint()));
    }
    // Algorithm ids of RFC 9980 and RFC 9580: 35, 25, 9 (AES-256) and 2 (OCB).
    assert_eq!(u8::from(first.algorithm().unwrap()), 35);
    assert_eq!(u8::from(second.algorithm().unwrap()), 25);
    let SymEncryptedProtectedDataConfig::V2 { sym_alg, aead, .. } = body.config() else {
        panic!("not version 2");
    };
    assert_eq!((u8::from(*sym_alg), u8::from(*aead)), (9, 2));

    let mut opened = Message::from_bytes(&message[..])
        .unwrap()
        .decrypt(&Password::empty(), account())
        .unwrap();
    assert_eq!(opened.as_data_vec().unwrap(), TEXT);
}

#[test]
fn sizes_around_the_chunk_borders() {
    let key = secret(account());
    for size in [0, 1, 65_535, 65_536, 65_537, 131_072, 200_000] {
        let text: Vec<u8> = (0..=250).cycle().take(size).collect();
        let (pkesk, seipd) = seal(&text, false);
        assert!(open(&pkesk, &seipd, &key).unwrap() == text, "{size} bytes");
    }
}

#[test]
fn two_seals_of_one_text_share_nothing() {
    let (first, second) = (seal(TEXT, false), seal(TEXT, false));
    assert_ne!(first.0, second.0);
    assert_ne!(first.1, second.1);
}
