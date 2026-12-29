#![forbid(unsafe_code)]
//! The two integers of the API (SCR-053, decision 5). Their limits are written out here.

use std::collections::BTreeMap;

use inkfold_wire::{Budget, Error, Int, UnsignedInt, read, write};
use proptest::prelude::*;
use serde::de::DeserializeOwned;

fn read_as<T: DeserializeOwned>(input: &str) -> Result<T, Error> {
    let mut budget = Budget {
        bytes: 1000,
        items: 10,
        depth: 10,
    };
    read(input.as_bytes(), &mut budget)
}

/// `cfg(test)` is always on here. Clippy allows `unwrap` in a helper only where it sees that.
#[cfg(test)]
fn int(number: i64) -> Int {
    Int::try_from(number).unwrap()
}

#[cfg(test)]
fn unsigned(number: u64) -> UnsignedInt {
    UnsignedInt::try_from(number).unwrap()
}

#[test]
fn an_integer_in_the_range_is_read_and_written() {
    for (text, number) in [
        ("0", 0),
        ("9007199254740991", 9_007_199_254_740_991),
        ("-9007199254740991", -9_007_199_254_740_991),
    ] {
        assert_eq!(read_as(text), Ok(int(number)), "{text}");
        assert_eq!(write(&int(number)).unwrap(), text.as_bytes());
    }
    for (text, number) in [("0", 0), ("9007199254740991", 9_007_199_254_740_991)] {
        assert_eq!(read_as(text), Ok(unsigned(number)), "{text}");
        assert_eq!(write(&unsigned(number)).unwrap(), text.as_bytes());
    }
}

#[test]
fn any_other_value_is_refused() {
    for input in [
        "9007199254740992",
        "-9007199254740992",
        "9223372036854775808",
        "18446744073709551616",
        "-0",
        "1.0",
        "1e2",
        r#""1""#,
        "null",
        "[1]",
        "{}",
    ] {
        assert_eq!(read_as::<Int>(input), Err(Error::WrongShape), "{input}");
        let read = read_as::<UnsignedInt>(input);
        assert_eq!(read, Err(Error::WrongShape), "{input}");
    }
    assert_eq!(read_as::<UnsignedInt>("-1"), Err(Error::WrongShape));
}

#[test]
fn as_the_key_of_a_map_an_integer_has_one_spelling() {
    let json = r#"{"1":true}"#;
    let map = BTreeMap::from([(int(1), true)]);
    assert_eq!(read_as(json), Ok(map.clone()));
    assert_eq!(write(&map).unwrap(), json.as_bytes());
    let map = BTreeMap::from([(unsigned(1), true)]);
    assert_eq!(read_as(json), Ok(map.clone()));
    assert_eq!(write(&map).unwrap(), json.as_bytes());

    for key in ["01", "+1", "-0", "1.0", "9007199254740992", ""] {
        let json = format!(r#"{{"{key}":true}}"#);
        let read = read_as::<BTreeMap<Int, bool>>(&json);
        assert_eq!(read, Err(Error::WrongShape), "{json}");
        let read = read_as::<BTreeMap<UnsignedInt, bool>>(&json);
        assert_eq!(read, Err(Error::WrongShape), "{json}");
    }
}

#[test]
fn a_number_out_of_range_makes_no_integer() {
    for number in [-9_007_199_254_740_991, 9_007_199_254_740_991] {
        assert_eq!(Int::try_from(number).map(Int::get), Ok(number));
    }
    for number in [
        -9_007_199_254_740_992,
        9_007_199_254_740_992,
        i64::MIN,
        i64::MAX,
    ] {
        assert_eq!(Int::try_from(number), Err(Error::WrongShape), "{number}");
    }
    for number in [0, 9_007_199_254_740_991] {
        let made = UnsignedInt::try_from(number).map(UnsignedInt::get);
        assert_eq!(made, Ok(number));
    }
    for number in [9_007_199_254_740_992, u64::MAX] {
        let made = UnsignedInt::try_from(number);
        assert_eq!(made, Err(Error::WrongShape), "{number}");
    }
}

/// Only the error of `read` is promised here: the message of `serde` itself quotes a wrong value.
#[test]
fn inv_7_the_error_of_read_shows_no_number() {
    for input in ["9007199254747357", "7357.5", r#""7357""#] {
        for error in [
            read_as::<Int>(input).unwrap_err(),
            read_as::<UnsignedInt>(input).unwrap_err(),
        ] {
            assert!(!format!("{error:?} {error}").contains("7357"), "{input}");
        }
    }
}

proptest! {
    #[test]
    fn a_value_written_and_read_again_is_the_same(
        signed in -9_007_199_254_740_991..=9_007_199_254_740_991_i64,
        natural in 0..=9_007_199_254_740_991_u64,
    ) {
        let (signed, natural) = (int(signed), unsigned(natural));
        let text = String::from_utf8(write(&signed).unwrap()).unwrap();
        prop_assert_eq!(read_as(&text), Ok(signed));
        let text = String::from_utf8(write(&natural).unwrap()).unwrap();
        prop_assert_eq!(read_as(&text), Ok(natural));
    }
}
