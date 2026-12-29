//! What the signature decides, and what stands before it.

use inkfold_keybundle::{AikPublic, ReadError, write};

use crate::support::{
    LABEL, example, hex, pin_2, read, read_under, said, signed_again, signed_part, test_2,
};

/// The order of the group, *L*, least significant byte first (RFC 8032, 5.1).
const ORDER: &str = "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010";

/// Another good signature of TEST 1 over the example, with *r* = 1. No public function makes it: it is copied from the
/// independent check of SCR-049.
const SECOND_SIGNATURE: &str = "\
    5866666666666666666666666666666666666666666666666666666666666666\
    62bb07c27097d70652b44d6570b131de61a6efebd665322495e94ba5e97acd01";

/// Good signatures of TEST 1 over the fields of the example behind another label, or behind none. The public
/// functions sign nothing without a label of the registry, so OpenSSL made them.
const ANOTHER_LABEL: [(&[u8], &str); 3] = [
    (
        b"inkfoldmail/v2/sig/keybundle",
        "241c19697de3be3e302abf249b7c2199e53d84ec51cf40463d673ed942f999a1\
         2c434ccad96be1395c8fb172609ed8a5baa29fcb44848529f82cc575e4842b03",
    ),
    (
        b"inkfoldmail/v1/sig/device-list",
        "49b31ee1ee8e466f746f3e23d6ff751ff496d147fdf1d5a6ef5e0693dc828596\
         c5df3d681fe2d80c699592ee33f7039fd75e0e61b0cdb1046471f610fa857102",
    ),
    (
        b"INKFOLDMAIL/V1/SIG/KEYBUNDLE",
        "f1d75ee478fd615d8d22038db58189b9b1704360fc592d7390e07f3a3f42ab5f\
         7f42368cb8bba70f2097f7b77f36a01df7cbc62f00952ef2c5b41fd7d9630c01",
    ),
];
const NO_LABEL: &str = "\
    b97766930b1858a3131c037af8d6c7a6cb85b858310cc360b32136b28bb6f73f\
    81d1be251a30a626ffe5f427f1aa77a2620cc30fa6288b2540c31644d373ce09";

fn with_signature(signed_part: &[u8], signature: &[u8; 64]) -> Vec<u8> {
    [signed_part, signature].concat()
}

#[test]
fn inv_16_a_bundle_that_the_pinned_aik_did_not_sign_is_refused() {
    let forged = write(&said().contents(), &test_2()).unwrap();
    assert_eq!(read(&forged), Err(ReadError::NotSigned));
    // It is a good bundle, but of another key.
    assert_eq!(read_under(&pin_2(), &forged), Ok(said()));
    assert_eq!(read_under(&pin_2(), &example()), Err(ReadError::NotSigned));
}

#[test]
fn a_bit_changed_anywhere_is_refused() {
    let example = example();
    for offset in 0..example.len() {
        let mut changed = example.clone();
        changed[offset] ^= 1 << (offset % 8);
        let expected = if offset < LABEL.len() {
            ReadError::Malformed
        } else {
            ReadError::NotSigned
        };
        assert_eq!(read(&changed), Err(expected), "offset {offset}");
    }
}

#[test]
fn a_bundle_cut_anywhere_or_with_a_byte_behind_it_is_refused() {
    let mut example = example();
    for length in 0..example.len() {
        let expected = if length < LABEL.len() + 64 {
            ReadError::Malformed
        } else {
            ReadError::NotSigned
        };
        assert_eq!(read(&example[..length]), Err(expected), "{length} bytes");
    }
    example.push(0);
    assert_eq!(read(&example), Err(ReadError::NotSigned));
}

#[test]
fn a_signed_object_with_another_label_is_not_a_bundle() {
    let fields = &signed_part()[LABEL.len()..];
    for (label, signature) in ANOTHER_LABEL {
        let bytes = with_signature(&[label, fields].concat(), &hex(signature));
        assert_eq!(read(&bytes), Err(ReadError::Malformed));
    }
}

#[test]
fn a_signature_over_the_fields_without_the_label_does_not_count() {
    let bytes = with_signature(&signed_part(), &hex(NO_LABEL));
    assert_eq!(read(&bytes), Err(ReadError::NotSigned));
}

#[test]
fn a_label_that_goes_on_where_ours_ends_is_refused() {
    let fields = &signed_part()[LABEL.len()..];
    for more in [&b"x"[..], b"-another"] {
        let bytes = signed_again(&[more, fields].concat());
        assert_eq!(read(&bytes), Err(ReadError::Malformed));
    }
}

#[test]
fn an_s_that_is_not_reduced_is_refused() {
    let mut bytes = example();
    let mut carry = 0;
    for (byte, order) in bytes[227 + 32..].iter_mut().zip(hex::<32>(ORDER)) {
        let sum = u16::from(*byte) + u16::from(order) + carry;
        *byte = sum.to_le_bytes()[0];
        carry = sum >> 8;
    }
    assert_eq!(carry, 0);
    assert_eq!(read(&bytes), Err(ReadError::NotSigned));
}

/// `01` is the neutral point: with it as the pin and as *R*, the equation holds for every message. `02` is no point.
#[test]
fn a_pin_of_small_order_or_that_is_no_point_accepts_nothing() {
    let mut signature = [0; 64];
    signature[0] = 1;
    let bytes = with_signature(&signed_part(), &signature);
    for first in [1, 2] {
        let mut pin = [0; 32];
        pin[0] = first;
        for bytes in [&bytes, &example()] {
            assert_eq!(
                read_under(&AikPublic(pin), bytes),
                Err(ReadError::NotSigned)
            );
        }
    }
}

#[test]
fn a_second_signature_of_the_same_key_is_accepted() {
    let bytes = with_signature(&signed_part(), &hex(SECOND_SIGNATURE));
    assert_ne!(bytes, example());
    assert_eq!(read(&bytes), Ok(said()));
}
