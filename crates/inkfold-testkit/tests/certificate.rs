#![forbid(unsafe_code)]
//! The bytes of the test certificate, against DER written out by hand.

use inkfold_testkit::certificate;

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
