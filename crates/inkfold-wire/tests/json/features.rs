//! Cargo joins the features of a crate over one build, so another crate can turn on a feature of `serde_json`
//! that this one is built without (task card T02 and the review of pull request 19). Each test fails when the feature in its name is on.

use inkfold_wire::{Budget, read, write};
use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_json::{Deserializer, Value};

use crate::support::{AMPLE, read_as};

/// With the feature, a number that no integer type holds arrives as an object and is charged as one.
#[test]
fn the_feature_arbitrary_precision_is_off() {
    let mut flat = Budget { depth: 0, ..AMPLE };
    let number = read::<IgnoredAny>(b"123456789012345678901234567890", &mut flat);
    assert!(number.is_ok());
}

#[test]
fn the_feature_preserve_order_is_off() {
    let object = read_as::<Value>(r#"{"b":1,"a":2}"#).unwrap();
    assert_eq!(write(&object).unwrap(), br#"{"a":2,"b":1}"#);
}

/// The default way of reading is one step off for this number.
#[test]
fn the_feature_float_roundtrip_is_off() {
    let exact: f64 = "8.383658838626809e-78".parse().unwrap();
    let read = read_as::<f64>("8.383658838626809e-78").unwrap();
    assert_ne!(read.to_bits(), exact.to_bits());
}

/// With the feature, `serde_json` treats a type of this name as its own `RawValue`.
#[test]
fn the_feature_raw_value_is_off() {
    #[derive(Debug, PartialEq, Deserialize)]
    #[serde(rename = "$serde_json::private::RawValue")]
    struct Raw(String);

    assert_eq!(read_as::<Raw>(r#""a""#), Ok(Raw("a".to_owned())));
}

/// The feature adds a method and changes nothing else. A method of a type goes before one of a trait, so
/// the call below reaches the real one as soon as it exists, and then the deep input is read.
#[test]
fn the_feature_unbounded_depth_is_off() {
    trait Stub {
        fn disable_recursion_limit(&mut self) {}
    }
    impl<R> Stub for Deserializer<R> {}

    let input = "[".repeat(200) + &"]".repeat(200);
    let mut deep = Deserializer::from_str(&input);
    deep.disable_recursion_limit();
    assert!(Value::deserialize(&mut deep).is_err());
}
