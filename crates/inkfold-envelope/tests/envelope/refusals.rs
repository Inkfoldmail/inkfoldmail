//! The reader's refusals and their order (SCR-046, decision 4). An error that is not `Error::Hpke` was
//! given before HPKE was called.

use std::collections::BTreeSet;

use inkfold_crypto::hpke::HpkeError;
use inkfold_envelope::{Budget, Error, RoutingBytes, open};

use crate::support::{PLAINTEXT, ROUTING, keys};

/// What SCR-046 says about a header that differs from a valid one in this byte only.
fn refusal_of_a_changed_byte(offset: usize, value: u8, other_suite: u8) -> Error {
    match offset {
        0 | 1 => Error::WrongMagic,
        2 => Error::UnknownVersion,
        4 if value == other_suite => Error::WrongSuite,
        3 | 4 => Error::UnknownSuite,
        _ => Error::WrongLength,
    }
}

#[test]
fn every_other_value_of_every_header_byte_is_refused_by_its_own_name() {
    for (key, other_suite) in keys().iter().zip([2, 1]) {
        let mut container = key.seal();
        for offset in 0..7 {
            for value in (0..=255).filter(|value| *value != key.header[offset]) {
                container[offset] = value;
                assert_eq!(
                    key.refusal(&container),
                    refusal_of_a_changed_byte(offset, value, other_suite),
                    "byte {offset} is {value}"
                );
            }
            container[offset] = key.header[offset];
        }
        assert!(key.open(ROUTING, &container).is_ok());
    }
}

#[test]
fn a_suite_that_the_spec_does_not_list_is_unknown() {
    for key in keys() {
        let mut container = key.seal();
        for suite in [[0, 0], [0, 3], [1, 0], [2, 0], [0xff, 0xff]] {
            container[3..5].copy_from_slice(&suite);
            assert_eq!(key.refusal(&container), Error::UnknownSuite, "{suite:?}");
        }
    }
}

#[test]
fn an_envelope_for_the_other_suite_is_refused_as_that() {
    let [first, second] = keys();
    assert_eq!(first.refusal(&second.seal()), Error::WrongSuite);
    assert_eq!(second.refusal(&first.seal()), Error::WrongSuite);
}

#[test]
fn a_length_that_is_not_the_suites_is_refused_with_enough_bytes_behind_it() {
    // 0, one less, one more, the other suite's, the two bytes swapped, 65,535.
    let lengths: [[u16; 6]; 2] = [
        [0, 31, 33, 1_120, 0x2000, 65_535],
        [0, 1_119, 1_121, 32, 0x6004, 65_535],
    ];
    for (key, lengths) in keys().iter().zip(lengths) {
        let mut container = key.seal();
        container.resize(7 + 65_535 + 100, 0);
        for length in lengths {
            container[5] = u8::try_from(length / 256).unwrap();
            container[6] = u8::try_from(length % 256).unwrap();
            assert_eq!(key.refusal(&container), Error::WrongLength, "{length}");
        }
    }
}

#[test]
fn a_container_cut_at_any_length_does_not_open() {
    for key in keys() {
        let container = key.seal();
        for length in 0..container.len() {
            let expected = if length < 7 + key.enc_len {
                Error::CutShort
            } else {
                Error::Hpke(HpkeError::Open)
            };
            assert_eq!(key.refusal(&container[..length]), expected, "{length}");
        }
    }
}

/// Each container has the fault it is refused for and, wherever both can be there, those of the later steps.
#[test]
fn of_several_faults_the_first_in_the_order_is_named() {
    let [key, _] = keys();
    let mut nothing = Budget { bytes: 0 };
    assert_eq!(
        open(key.suite, &[], ROUTING, b"XX", &mut nothing).unwrap_err(),
        Error::OverBudget
    );
    let [no_bytes, enc] = [&[][..], &[0; 32]];
    for (header, behind, expected) in [
        (&b"XX\x02\x00\x03\x00"[..], no_bytes, Error::CutShort),
        (b"XX\x02\x00\x03\x00\x01", no_bytes, Error::WrongMagic),
        (b"VE\x02\x00\x03\x00\x01", no_bytes, Error::UnknownVersion),
        (b"VE\x01\x00\x03\x00\x01", no_bytes, Error::UnknownSuite),
        (b"VE\x01\x00\x02\x00\x01", no_bytes, Error::WrongSuite),
        (b"VE\x01\x00\x01\x00\x21", no_bytes, Error::WrongLength),
        (b"VE\x01\x00\x01\x00\x20", &enc[..31], Error::CutShort),
        // Nothing is left but HPKE, and only now is the key's length seen.
        (
            b"VE\x01\x00\x01\x00\x20",
            enc,
            Error::Hpke(HpkeError::PrivateKeyLength),
        ),
    ] {
        let mut budget = Budget { bytes: 100 };
        let container = [header, behind].concat();
        let refusal = open(key.suite, &[], ROUTING, &container, &mut budget).unwrap_err();
        assert_eq!(refusal, expected, "{header:?}");
    }
}

#[test]
fn inv_5_a_budget_of_the_containers_length_is_enough_and_one_byte_less_is_not() {
    for key in keys() {
        let sealed = key.seal();
        let mut wrong_magic = sealed.clone();
        wrong_magic[0] = b'X';
        for (container, refusal) in [(sealed, None), (wrong_magic, Some(Error::WrongMagic))] {
            let mut budget = Budget {
                bytes: container.len(),
            };
            let result = open(key.suite, &key.private, ROUTING, &container, &mut budget);
            assert_eq!(result.err(), refusal);
            assert_eq!(budget.bytes, 0, "what was read is spent, opened or not");

            let short = Budget {
                bytes: container.len() - 1,
            };
            let mut budget = short;
            let result = open(key.suite, &key.private, ROUTING, &container, &mut budget);
            assert_eq!(result.unwrap_err(), Error::OverBudget);
            assert_eq!(budget, short, "nothing was read, so nothing is spent");
        }
    }
}

#[test]
fn inv_5_one_budget_covers_several_calls() {
    let [key, _] = keys();
    let container = key.seal();
    let mut budget = Budget {
        bytes: 2 * container.len() + 1,
    };
    let mut open = || open(key.suite, &key.private, ROUTING, &container, &mut budget).err();
    assert_eq!(
        [open(), open(), open()],
        [None, None, Some(Error::OverBudget)]
    );
}

#[test]
fn inv_5_a_header_with_nothing_behind_it_is_refused() {
    for key in keys() {
        assert_eq!(key.refusal(&key.header), Error::CutShort);
        let mut header = key.header;
        header[5..].fill(0xff);
        assert_eq!(key.refusal(&header), Error::WrongLength);
    }
}

#[test]
fn inv_7_no_error_shows_anything_from_the_input() {
    const MARKER: &[u8] = b"inkfold-marker";
    let shown = |bytes: &[u8]| {
        let list = format!("{bytes:?}");
        [
            String::from_utf8_lossy(bytes).into_owned(),
            list.trim_matches(['[', ']']).to_owned(),
        ]
    };
    let [key, other] = keys();
    let mut budget = Budget { bytes: usize::MAX };
    let sealed = inkfold_envelope::seal(key.suite, &key.public, RoutingBytes(MARKER), MARKER);
    let sealed = sealed.unwrap();
    let opened = key.open(RoutingBytes(MARKER), &sealed).unwrap();
    assert_eq!(*opened, *MARKER);
    assert_eq!(format!("{opened:?}"), "Secret(..)");

    let with = |header: &[u8]| [header, MARKER].concat();
    let mut errors = vec![
        open(
            key.suite,
            MARKER,
            RoutingBytes(MARKER),
            &sealed,
            &mut budget,
        )
        .unwrap_err(),
        open(
            key.suite,
            MARKER,
            RoutingBytes(MARKER),
            MARKER,
            &mut Budget { bytes: 0 },
        )
        .unwrap_err(),
        key.open(ROUTING, &sealed).unwrap_err(),
    ];
    for container in [
        MARKER.to_vec(),
        with(&key.header),
        with(b"VE\x02"),
        with(b"VE\x01"),
        with(&other.header),
        with(b"VE\x01\x00\x01"),
    ] {
        errors.push(key.open(RoutingBytes(MARKER), &container).unwrap_err());
    }

    let texts: BTreeSet<_> = errors.iter().map(ToString::to_string).collect();
    assert_eq!(texts.len(), 9, "seven refusals and two failures of HPKE");
    for error in errors {
        let text = format!("{error} {error:?}");
        for secret in shown(MARKER).iter().chain(&shown(PLAINTEXT)) {
            assert!(!text.contains(secret), "{text}");
        }
    }
}
