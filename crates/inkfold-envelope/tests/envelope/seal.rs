//! What is written, and what it is bound to.

use inkfold_crypto::hpke::{self, HpkeError};
use inkfold_crypto::labels;
use inkfold_envelope::{BUCKET_SIZES, Error, RoutingBytes, seal};

use crate::support::{PLAINTEXT, ROUTING, keys};

const NOT_OPENED: Error = Error::Hpke(HpkeError::Open);

#[test]
fn a_sealed_envelope_starts_with_the_seven_bytes_of_its_suite() {
    for key in keys() {
        assert_eq!(key.seal()[..7], key.header, "{:?}", key.suite);
    }
}

#[test]
fn a_sealed_envelope_is_header_encapsulation_plaintext_and_tag() {
    for key in keys() {
        assert_eq!(key.seal().len(), 7 + key.enc_len + PLAINTEXT.len() + 16);
    }
}

#[test]
fn what_is_sealed_opens_to_the_same_bytes() {
    for key in keys() {
        for plaintext in [&b""[..], PLAINTEXT, &vec![0; 70_000]] {
            for routing in [RoutingBytes(b""), ROUTING] {
                let container = seal(key.suite, &key.public, routing, plaintext).unwrap();
                assert_eq!(*key.open(routing, &container).unwrap(), *plaintext);
            }
        }
    }
}

#[test]
fn every_seal_has_an_encapsulation_of_its_own() {
    for key in keys() {
        let enc = 7..7 + key.enc_len;
        assert_ne!(key.seal()[enc.clone()], key.seal()[enc]);
    }
}

/// The parts put together here and not by the crate: the label is the `info`, the routing bytes are
/// the `aad`.
#[test]
fn an_envelope_put_together_by_hand_opens_only_under_the_envelope_label() {
    for key in keys() {
        let by_hand = |info: &str| {
            let sealed = hpke::seal_once(
                key.suite,
                &key.public,
                info.as_bytes(),
                ROUTING.0,
                PLAINTEXT,
            )
            .unwrap();
            [&key.header[..], &sealed.encapsulation, &sealed.ciphertext].concat()
        };
        let opened = key.open(ROUTING, &by_hand(labels::ENVELOPE)).unwrap();
        assert_eq!(*opened, *PLAINTEXT);
        assert_eq!(key.refusal(&by_hand(labels::SUBMISSION)), NOT_OPENED);
        assert_eq!(key.refusal(&by_hand("")), NOT_OPENED);
    }
}

#[test]
fn other_routing_bytes_do_not_open_the_envelope() {
    for key in keys() {
        let container = key.seal();
        for routing in [
            &b""[..],
            b"other",
            b"routinf",
            b"Routing",
            b"routin",
            b"routing\0",
        ] {
            let refusal = key.open(RoutingBytes(routing), &container).unwrap_err();
            assert_eq!(refusal, NOT_OPENED, "{routing:?}");
        }
    }
}

#[test]
fn a_container_with_any_one_byte_changed_does_not_open() {
    for key in keys() {
        let mut container = key.seal();
        for at in 0..container.len() {
            // 0x80 also covers the top bit of an X25519 share, which the curve itself ignores.
            for change in [0x01, 0x80] {
                container[at] ^= change;
                assert!(key.open(ROUTING, &container).is_err(), "byte {at}");
                container[at] ^= change;
            }
        }
        assert!(key.open(ROUTING, &container).is_ok());
    }
}

#[test]
fn a_container_with_a_byte_added_does_not_open() {
    for key in keys() {
        let container = [&key.seal()[..], &[0]].concat();
        assert_eq!(key.refusal(&container), NOT_OPENED);
    }
}

#[test]
fn another_private_key_of_the_same_suite_does_not_open_the_envelope() {
    for mut key in keys() {
        let container = key.seal();
        key.private = hpke::generate_key_pair(key.suite)
            .unwrap()
            .private_key
            .to_vec();
        assert_eq!(key.refusal(&container), NOT_OPENED);
    }
}

/// Private keys of both suites have 32 bytes, so only HPKE can notice.
#[test]
fn a_private_key_of_the_other_suite_does_not_open_the_envelope() {
    let [mut first, mut second] = keys();
    std::mem::swap(&mut first.private, &mut second.private);
    for key in [first, second] {
        assert_eq!(key.refusal(&key.seal()), NOT_OPENED);
    }
}

#[test]
fn a_public_key_of_the_other_suite_seals_nothing() {
    let [first, second] = keys();
    for (suite, public) in [(first.suite, second.public), (second.suite, first.public)] {
        let refusal = seal(suite, &public, ROUTING, PLAINTEXT).unwrap_err();
        assert_eq!(refusal, Error::Hpke(HpkeError::PublicKeyLength));
    }
}

#[test]
fn the_bucket_sizes_are_those_of_the_spec() {
    assert_eq!(
        BUCKET_SIZES,
        [
            4_096, 16_384, 65_536, 262_144, 1_048_576, 4_194_304, 16_777_216, 67_108_864
        ]
    );
}
