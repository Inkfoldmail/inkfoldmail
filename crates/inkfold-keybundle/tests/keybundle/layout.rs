//! Bundles that the AIK signed and that are not of this format. Each differs from the example in the named fault only.

use inkfold_crypto::hpke::Suite;
use inkfold_keybundle::ReadError;

use crate::support::{
    count, fields, lp, lp_claiming, mek_pub, read, said, signed_again, signed_fields, with_field,
};

const MALFORMED: Result<crate::support::Said, ReadError> = Err(ReadError::Malformed);

#[test]
fn a_field_of_another_width_is_refused() {
    for (number, widths) in [
        (1, &[15, 17][..]),
        (2, &[4, 7, 9]),
        (3, &[0]),
        // Eight zero bytes would be a list with one empty item.
        (5, &[1, 8]),
        (6, &[0, 31, 33]),
        (7, &[4, 9]),
        (8, &[0, 15, 17]),
    ] {
        for width in widths {
            let bytes = with_field(number, vec![0; *width]);
            assert_eq!(read(&bytes), MALFORMED, "field {number}, {width} bytes");
        }
    }
}

#[test]
fn a_suite_that_is_not_listed_is_refused() {
    let suites: [&[u8]; 7] = [
        &[0, 0],
        &[0, 3],
        &[1, 0],
        &[2, 0],
        &[0xFF, 0xFF],
        &[1],
        &[0, 0, 1],
    ];
    for suite in suites {
        let bytes = with_field(4, mek_pub(suite, &count::<32>(0x40)));
        assert_eq!(read(&bytes), MALFORMED, "{suite:?}");
    }
}

#[test]
fn a_key_of_another_length_than_its_suite_is_refused() {
    for (suite, lengths) in [(1, &[0, 31, 33, 1216][..]), (2, &[32, 1215, 1217])] {
        for length in lengths {
            let bytes = with_field(4, mek_pub(&[0, suite], &vec![0x40; *length]));
            assert_eq!(read(&bytes), MALFORMED, "suite {suite}, {length} bytes");
        }
    }
}

#[test]
fn a_key_of_suite_2_is_read() {
    let mut expected = said();
    expected.suite = Suite::XWing;
    expected.key = vec![0x40; 1216];
    let bytes = with_field(4, mek_pub(&[0, 2], &expected.key));
    assert_eq!(read(&bytes), Ok(expected));
}

#[test]
fn a_mek_pub_of_another_form_is_refused() {
    let key = count::<32>(0x40);
    let suite = [0, 1];
    for (name, field) in [
        ("empty", vec![]),
        ("without prefixes", [&suite[..], &key].concat()),
        ("the suite alone", lp(&suite)),
        ("the key first", [lp(&key), lp(&suite)].concat()),
        (
            "a byte behind the key",
            [mek_pub(&suite, &key), vec![0]].concat(),
        ),
        ("a key of 33", [lp(&suite), lp_claiming(33, &key)].concat()),
        (
            "a key of 2^64 - 1",
            [lp(&suite), lp_claiming(u64::MAX, &key)].concat(),
        ),
        (
            "a suite of 2^32 + 2",
            [lp_claiming((1 << 32) + 2, &suite), lp(&key)].concat(),
        ),
    ] {
        assert_eq!(read(&with_field(4, field)), MALFORMED, "{name}");
    }
}

#[test]
fn a_length_past_the_end_is_refused() {
    let fields = fields();
    let before = [lp(&fields[0]), lp(&fields[1])].concat();
    let behind = fields[3..].iter().map(|field| lp(field));
    let from_cert = [fields[2].clone(), behind.collect::<Vec<_>>().concat()].concat();
    let left = from_cert.len() as u64;
    for length in [u64::MAX, 1 << 63, (1 << 32) + 5, left + 1] {
        let bytes = signed_again(&[&before[..], &lp_claiming(length, &from_cert)].concat());
        assert_eq!(read(&bytes), MALFORMED, "{length}");
    }
}

#[test]
fn a_field_missing_moved_or_left_over_is_refused() {
    let fields = fields();
    let mut swapped = fields.clone();
    swapped.swap(1, 2);
    let prefixed: Vec<_> = fields.iter().map(|field| lp(field)).collect();
    for (name, bytes) in [
        ("the label alone", signed_again(&[])),
        ("seven fields", signed_fields(&fields[..7])),
        ("cert before version", signed_fields(&swapped)),
        (
            "a ninth field",
            signed_fields(&[&fields[..], &[vec![]]].concat()),
        ),
        (
            "a byte behind the last",
            signed_again(&[prefixed.concat(), vec![0]].concat()),
        ),
    ] {
        assert_eq!(read(&bytes), MALFORMED, "{name}");
    }
}
