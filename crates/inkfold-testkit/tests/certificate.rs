#![forbid(unsafe_code)]
//! The bytes of the test certificate, against DER written out by hand.

use ed25519_dalek::{Signature, VerifyingKey};
use inkfold_testkit::{Signed, certificate, signed_certificate};

const DATES: [&str; 2] = ["200101000000Z", "20990101000000Z"];

/// All before the key.
const HEAD: &[u8] = b"\xa0\x03\x02\x01\x02\x02\x01\x01\
    \x30\x05\x06\x03\x2b\x65\x70\
    \x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04test\
    \x30\x20\x17\x0d200101000000Z\x18\x0f20990101000000Z\
    \x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04test";

#[test]
fn it_has_the_parts_of_rfc_5280_and_a_filler_for_its_signature() {
    let made = certificate(b"\x30\x01\x07", DATES);
    let expected = [
        &b"\x30\x81\xa2\x30\x56"[..],
        HEAD,
        b"\x30\x01\x07\x30\x05\x06\x03\x2b\x65\x70\x03\x41\x00",
        &[0; 64],
    ];
    assert_eq!(made, expected.concat());
}

#[test]
fn each_form_of_a_length_starts_where_der_has_it() {
    // The signed part starts at the first length that is not the certificate's own.
    for (length, head) in [
        (127, &[0x30, 0x7f, 0xa0][..]),
        (128, &[0x30, 0x81, 0x80, 0xa0]),
        (255, &[0x30, 0x81, 0xff, 0xa0]),
        (256, &[0x30, 0x82, 1, 0, 0xa0]),
    ] {
        let made = certificate(&vec![9; length - HEAD.len()], DATES);
        let own = if made[1] == 0x81 { 3 } else { 4 };
        assert_eq!(&made[own..own + head.len()], head, "{length}");
    }
}

/// The secret and the public key of RFC 8032, 7.1, TEST 1.
const SEED: [u8; 32] = *b"\x9d\x61\xb1\x9d\xef\xfd\x5a\x60\xba\x84\x4a\xf4\x92\xec\x2c\xc4\
    \x44\x49\xc5\x69\x7b\x32\x69\x19\x70\x3b\xac\x03\x1c\xae\x7f\x60";
const PUBLIC: [u8; 32] = *b"\xd7\x5a\x98\x01\x82\xb1\x0a\xb7\xd5\x4b\xfe\xd3\xc9\x64\x07\x3a\
    \x0e\xe1\x72\xf3\xda\xa6\x23\x25\xaf\x02\x1a\x68\xf7\x07\x51\x1a";

/// The signed part of a leaf `ab`, issued by `ca`, with the names `ab` and 192.0.2.1, written out by hand.
const LEAF: &[u8] = b"\x30\x77\xa0\x03\x02\x01\x02\x02\x01\x01\
    \x30\x05\x06\x03\x2b\x65\x70\
    \x30\x0d\x31\x0b\x30\x09\x06\x03\x55\x04\x03\x0c\x02ca\
    \x30\x1e\x17\x0d200101000000Z\x17\x0d210101000000Z\
    \x30\x0d\x31\x0b\x30\x09\x06\x03\x55\x04\x03\x0c\x02ab\
    \x30\x01\x07\
    \xa3\x25\x30\x23\
    \x30\x0c\x06\x03\x55\x1d\x13\x01\x01\xff\x04\x02\x30\x00\
    \x30\x13\x06\x03\x55\x1d\x11\x04\x0c\x30\x0a\x82\x02ab\x87\x04\xc0\x00\x02\x01";

#[test]
fn a_signed_certificate_has_its_names_its_constraints_and_a_signature_of_its_issuer() {
    let parts = Signed {
        subject: "ab",
        issuer: "ca",
        spki: b"\x30\x01\x07",
        issuer_seed: &SEED,
        validity: ["200101000000Z", "210101000000Z"],
        dns_names: &["ab"],
        addresses: &[[192, 0, 2, 1]],
        ca: false,
    };
    let made = signed_certificate(&parts);
    assert_eq!(&made[..3], b"\x30\x81\xc3");
    let (signed, signature) = made[3..].split_at(LEAF.len());
    assert_eq!(signed, LEAF);
    assert_eq!(
        &signature[..10],
        b"\x30\x05\x06\x03\x2b\x65\x70\x03\x41\x00"
    );
    let signature = Signature::from_slice(&signature[10..]).unwrap();
    let issuer = VerifyingKey::from_bytes(&PUBLIC).unwrap();
    issuer.verify_strict(signed, &signature).unwrap();
}
