use inkfold_wire::Error;
use serde::de::{DeserializeOwned, IgnoredAny};

use crate::support::{Mail, read_as};

fn assert_wrong_shape<T: DeserializeOwned>(input: &str) {
    assert_eq!(
        read_as::<T>(input).err(),
        Some(Error::WrongShape),
        "{input}"
    );
}

#[test]
fn an_unknown_field_is_refused() {
    assert!(read_as::<Mail>(r#"{"id":"a","parts":[{"size":1}]}"#).is_ok());
    assert_wrong_shape::<Mail>(r#"{"id":"a","new":1}"#);
    assert_wrong_shape::<Mail>(r#"{"id":"a","parts":[{"Size":1}]}"#);
}

#[test]
fn an_integer_that_does_not_fit_its_type_is_refused() {
    assert_eq!(read_as::<u8>("255"), Ok(255));
    assert_eq!(read_as::<i8>("-128"), Ok(-128));
    assert_eq!(read_as::<i8>("127"), Ok(127));
    assert_eq!(read_as::<u64>("18446744073709551615"), Ok(u64::MAX));
    assert_eq!(read_as::<i64>("-9223372036854775808"), Ok(i64::MIN));
    assert_wrong_shape::<u8>("256");
    assert_wrong_shape::<i8>("-129");
    assert_wrong_shape::<i8>("128");
    assert_wrong_shape::<u64>("18446744073709551616");
    assert_wrong_shape::<i64>("-9223372036854775809");
    assert_wrong_shape::<i64>("9223372036854775808");
    assert_wrong_shape::<Mail>(r#"{"size":256}"#);
}

#[test]
fn a_negative_number_is_refused_for_an_unsigned_type() {
    assert_eq!(read_as::<u64>("1"), Ok(1));
    for input in ["-1", "-0", "-9223372036854775808"] {
        assert_wrong_shape::<u64>(input);
    }
}

#[test]
fn a_negative_zero_is_refused_for_a_signed_integer() {
    assert_eq!(read_as::<i64>("0"), Ok(0));
    assert_wrong_shape::<i64>("-0");
}

#[test]
fn a_fraction_or_an_exponent_is_refused_for_an_integer() {
    assert_eq!(read_as::<u64>("100"), Ok(100));
    for input in ["1.5", "1.0", "1e2", "1E2", "100e-2", "0.0"] {
        assert_wrong_shape::<u64>(input);
        assert_wrong_shape::<i64>(input);
    }
}

#[test]
fn a_value_of_another_type_is_refused() {
    assert_wrong_shape::<Mail>(r#"{"size":"1"}"#);
    assert_wrong_shape::<Mail>(r#"{"size":null}"#);
    assert_wrong_shape::<Mail>(r#"{"id":1}"#);
    assert_wrong_shape::<Mail>(r#"{"flags":{"x":1}}"#);
}

#[test]
fn every_kind_of_value_is_read() {
    for input in [
        "null",
        "true",
        "false",
        "-1",
        "18446744073709551615",
        "1.5e3",
        r#""a\n\u0061""#,
        "[]",
        "{}",
    ] {
        for input in [input, &format!("[{input}]"), &format!(r#"{{"a":{input}}}"#)] {
            assert!(read_as::<IgnoredAny>(input).is_ok(), "{input}");
        }
    }
}
