#![forbid(unsafe_code)]
//! The bytes of the test certificate, against DER written out by hand.

use inkfold_testkit::certificate;

const DATES: [&str; 2] = ["200101000000Z", "20990101000000Z"];

/// All that lies in the signed part, for a key of `30 01 07` and an algorithm of `30 01 09`.
const SIGNED: &[u8] = b"\xa0\x03\x02\x01\x02\x02\x01\x01\
    \x30\x01\x09\
    \x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04test\
    \x30\x20\x17\x0d200101000000Z\x18\x0f20990101000000Z\
    \x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04test\
    \x30\x01\x07";

#[test]
fn it_has_the_parts_of_rfc_5280_and_signs_the_first_of_them() {
    let signed = [&[0x30, 0x52][..], SIGNED].concat();
    let made = certificate(b"\x30\x01\x07", b"\x30\x01\x09", DATES, |message| {
        assert_eq!(message, signed);
        vec![5, 6]
    });
    let expected = [
        &[0x30, 0x5c][..],
        &signed,
        b"\x30\x01\x09\x03\x03\x00\x05\x06",
    ]
    .concat();
    assert_eq!(made, expected);
}

#[test]
fn each_form_of_a_length_starts_where_der_has_it() {
    // The bit string holds one byte more than the signature.
    for (signature, head) in [
        (126, &[3, 0x7f][..]),
        (127, &[3, 0x81, 0x80]),
        (254, &[3, 0x81, 0xff]),
        (255, &[3, 0x82, 1, 0]),
    ] {
        let made = certificate(&[], &[], DATES, |_| vec![9; signature]);
        let at = made.len() - signature - 1 - head.len();
        assert_eq!(&made[at..at + head.len()], head, "{signature}");
    }
}
