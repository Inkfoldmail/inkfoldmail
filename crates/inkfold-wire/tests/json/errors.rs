use std::collections::BTreeMap;
use std::error::Error as _;

use inkfold_wire::{Budget, Error, read, write};

use crate::support::{AMPLE, Mail, read_as};

const MARKER: &str = "canary7f3a";

fn assert_silent(error: Error) {
    let text = format!("{error:?} {error:#?} {error}");
    assert!(!text.contains(MARKER), "{text}");
    assert!(error.source().is_none());
}

#[test]
fn inv_7_no_error_repeats_the_input() {
    let cases = [
        (format!(r#"{{"{MARKER}":1}}"#), Error::WrongShape),
        (format!(r#"{{"size":"{MARKER}"}}"#), Error::WrongShape),
        (
            format!(r#"{{"{MARKER}":1,"{MARKER}":1}}"#),
            Error::DuplicateKey,
        ),
        (format!(r#""{MARKER}" {MARKER}"#), Error::Malformed),
    ];
    for (input, expected) in cases {
        let error = read_as::<Mail>(&input).unwrap_err();
        assert_eq!(error, expected, "{input}");
        assert_silent(error);
    }
}

#[test]
fn inv_7_no_limit_repeats_the_input() {
    let input = format!(r#"{{"id":"{MARKER}"}}"#);
    let cases = [
        (Budget { bytes: 5, ..AMPLE }, Error::BytesSpent),
        (Budget { items: 0, ..AMPLE }, Error::ItemsSpent),
        (Budget { depth: 0, ..AMPLE }, Error::DepthSpent),
    ];
    for (mut budget, expected) in cases {
        let error = read::<Mail>(input.as_bytes(), &mut budget).unwrap_err();
        assert_eq!(error, expected);
        assert_silent(error);
    }
}

#[test]
fn every_error_has_its_own_text() {
    let errors = [
        Error::BytesSpent,
        Error::ItemsSpent,
        Error::DepthSpent,
        Error::DuplicateKey,
        Error::Malformed,
        Error::WrongShape,
        Error::Unwritable,
    ];
    let mut texts = errors.map(|error| error.to_string()).to_vec();
    texts.sort();
    texts.dedup();
    assert_eq!(texts.len(), errors.len());
    assert!(!texts.contains(&String::new()));
}

#[test]
fn inv_7_a_value_that_json_cannot_hold_is_an_error() {
    assert_eq!(write(&BTreeMap::from([(1, 2)])).unwrap(), br#"{"1":2}"#);
    let error = write(&BTreeMap::from([((1, MARKER), 2)])).unwrap_err();
    assert_eq!(error, Error::Unwritable);
    assert_silent(error);
}
