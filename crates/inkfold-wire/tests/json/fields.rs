//! The four kinds of field, the `true` of a set, and the types with their limits in them.

use std::collections::BTreeMap;

use inkfold_wire::{
    AnyId, Between, BlobId, Bytes, BytesBetween, CreationId, Error, Given, Singleton, SubmissionId,
    True, never_null, write,
};
use serde::{Deserialize, Serialize};

use crate::support::{assert_refused, assert_same_text, read_as};

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Required {
    a: u8,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequiredNullable {
    #[serde(deserialize_with = "Option::deserialize")]
    a: Option<u8>,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Optional {
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    a: Option<u8>,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OptionalNullable {
    #[serde(default, skip_serializing_if = "Given::is_absent")]
    a: Given<u8>,
}

const ABSENT: &str = "{}";
const NULL: &str = r#"{"a":null}"#;
const VALUE: &str = r#"{"a":1}"#;
const WRONG: [&str; 4] = [
    r#"{"a":"1"}"#,
    r#"{"a":256}"#,
    r#"{"a":[1]}"#,
    r#"{"a":{}}"#,
];

#[test]
fn a_required_field_is_there_and_not_null() {
    assert_eq!(read_as(VALUE), Ok(Required { a: 1 }));
    assert_same_text::<Required>(VALUE);
    assert_refused::<Required>(&[ABSENT, NULL]);
    assert_refused::<Required>(&WRONG);
}

#[test]
fn a_required_nullable_field_is_there() {
    assert_eq!(read_as(VALUE), Ok(RequiredNullable { a: Some(1) }));
    assert_eq!(read_as(NULL), Ok(RequiredNullable { a: None }));
    assert_same_text::<RequiredNullable>(VALUE);
    assert_same_text::<RequiredNullable>(NULL);
    assert_refused::<RequiredNullable>(&[ABSENT]);
    assert_refused::<RequiredNullable>(&WRONG);
}

#[test]
fn an_optional_field_is_not_null() {
    assert_eq!(read_as(ABSENT), Ok(Optional { a: None }));
    assert_eq!(read_as(VALUE), Ok(Optional { a: Some(1) }));
    assert_same_text::<Optional>(ABSENT);
    assert_same_text::<Optional>(VALUE);
    assert_refused::<Optional>(&[NULL]);
    assert_refused::<Optional>(&WRONG);
}

#[test]
fn an_optional_nullable_field_keeps_absent_and_null_apart() {
    assert_eq!(read_as(ABSENT), Ok(OptionalNullable { a: Given::Absent }));
    assert_eq!(read_as(NULL), Ok(OptionalNullable { a: Given::Null }));
    assert_eq!(read_as(VALUE), Ok(OptionalNullable { a: Given::Value(1) }));
    for text in [ABSENT, NULL, VALUE] {
        assert_same_text::<OptionalNullable>(text);
    }
    assert_refused::<OptionalNullable>(&WRONG);
}

/// A field that forgets `skip_serializing_if` would otherwise say `null` for "not given".
#[test]
fn an_absent_value_is_never_written_as_null() {
    assert_eq!(write(&Given::<u8>::Absent), Err(Error::Unwritable));
    assert_eq!(write(&Given::<u8>::Null).unwrap(), b"null");
}

/// Not a promise: why the documentation asks for `default` on each [`Given`], and for no bare `Option`.
#[test]
fn known_limit_without_its_attributes_a_missing_field_is_taken_for_null() {
    #[derive(Debug, PartialEq, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Bare {
        a: Option<u8>,
        b: Given<u8>,
    }
    let null = Bare {
        a: None,
        b: Given::Null,
    };
    assert_eq!(read_as(ABSENT), Ok(null));
}

#[test]
fn the_values_of_a_set_are_true_and_nothing_else() {
    assert_eq!(read_as("true"), Ok(True::Yes));
    assert_same_text::<BTreeMap<String, True>>(r#"{"$seen":true,"m1":true}"#);
    assert_refused::<True>(&["false", "null", "1", r#""true""#, "[true]", "{}", "[]"]);
}

#[test]
fn an_integer_keeps_its_limits() {
    type Narrow = Between<-1, 100>;
    for text in ["-1", "0", "100"] {
        assert_same_text::<Narrow>(text);
    }
    assert_eq!(read_as::<Narrow>("100").unwrap().get(), 100);
    assert_refused::<Narrow>(&["-2", "101", "-0", "1.0", "1e1", "null", r#""1""#, "[1]"]);
    assert_eq!(Narrow::try_from(100).unwrap().get(), 100);
    for number in [-2, 101, i64::MIN, i64::MAX] {
        assert_eq!(Narrow::try_from(number), Err(Error::WrongShape));
    }
}

/// Whatever the limits say: SCR-053, decision 5.
#[test]
fn no_limit_lets_an_integer_beyond_2_to_the_53() {
    type Wide = Between<{ i64::MIN }, { i64::MAX }>;
    for text in ["9007199254740991", "-9007199254740991"] {
        assert_same_text::<Wide>(text);
    }
    assert_refused::<Wide>(&[
        "9007199254740992",
        "-9007199254740992",
        "18446744073709551616",
    ]);
}

#[test]
fn bytes_keep_their_limits() {
    type Short = BytesBetween<2, 4>;
    // The bytes 1 to 5, from the first two on.
    for (text, bytes) in [
        (r#""AQI""#, &[1, 2][..]),
        (r#""AQID""#, &[1, 2, 3]),
        (r#""AQIDBA""#, &[1, 2, 3, 4]),
    ] {
        assert_same_text::<Short>(text);
        assert_eq!(read_as::<Short>(text).unwrap().get(), bytes);
        assert_eq!(Short::try_from(Bytes(bytes.to_vec())).unwrap().get(), bytes);
    }
    let others = [
        r#""""#,
        r#""AQ""#,
        r#""AQIDBAU""#,
        r#""AQI=""#,
        "null",
        "[1,2]",
    ];
    assert_refused::<Short>(&others);
    for length in [0, 1, 5] {
        let refused = Short::try_from(Bytes(vec![0; length]));
        assert_eq!(refused.err(), Some(Error::WrongShape), "{length}");
    }
}

#[test]
fn an_id_of_the_rfc_has_1_to_255_of_its_characters() {
    const ALL: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let quoted = |text: &str| format!("\"{text}\"");
    for text in ["k", "k1", "-", ALL, &"k".repeat(255)] {
        assert_same_text::<CreationId>(&quoted(text));
        assert_same_text::<AnyId>(&quoted(text));
    }
    for text in [
        "",
        "#k1",
        "k 1",
        "k.1",
        "k/1",
        "k~1",
        "k=",
        "ké",
        "k\\u0000",
        &"k".repeat(256),
    ] {
        assert_refused::<CreationId>(&[&quoted(text)]);
        assert_refused::<AnyId>(&[&quoted(text)]);
    }
    assert_refused::<CreationId>(&["null", "1", "[]", "{}"]);
    assert_same_text::<BTreeMap<CreationId, u8>>(r#"{"k1":1,"k2":2}"#);
    assert_refused::<BTreeMap<CreationId, u8>>(&[r##"{"#k1":1}"##]);
}

#[test]
fn a_submission_id_has_the_text_of_a_blob_id() {
    let text = r#""d24d31ffb4ef5d15fba115260bc3c0e0""#;
    assert_same_text::<SubmissionId>(text);
    let id = read_as::<SubmissionId>(text).unwrap();
    assert_eq!(id.0, read_as::<BlobId>(text).unwrap().0);
    assert_refused::<SubmissionId>(&[
        r#""D24D31FFB4EF5D15FBA115260BC3C0E0""#,
        r#""d24d31ffb4ef5d15fba115260bc3c0e""#,
        r#""d24d31ff-b4ef-5d15-fba1-15260bc3c0e0""#,
    ]);
}

#[test]
fn an_object_that_exists_once_has_one_id() {
    assert_same_text::<Singleton>(r#""singleton""#);
    assert_same_text::<BTreeMap<Singleton, True>>(r#"{"singleton":true}"#);
    assert_refused::<Singleton>(&[r#""Singleton""#, r#""""#, r#""m1""#, "null", "{}", "[]"]);
}

#[test]
fn inv_7_the_debug_text_shows_no_id_and_no_bytes() {
    let marker = r#""abcdef""#;
    let shown = [
        format!("{:?}", read_as::<CreationId>(marker).unwrap()),
        format!("{:?}", read_as::<AnyId>(marker).unwrap()),
        format!("{:?}", SubmissionId([7; 16])),
        format!(
            "{:?}",
            BytesBetween::<0, 9>::try_from(Bytes(vec![7])).unwrap()
        ),
    ];
    assert_eq!(
        shown,
        ["CreationId", "AnyId", "SubmissionId", "BytesBetween(Bytes)"]
    );
}
