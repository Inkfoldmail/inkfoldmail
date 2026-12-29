//! An array where a struct or a struct variant is asked for (SCR-048). Types that `serde` reads from a
//! stored copy are in `known_limit_stored.rs`.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fmt::{self, Debug};
use std::net::Ipv4Addr;
use std::ops::Range;
use std::time::Duration;

use inkfold_wire::{Budget, Error, ErrorName, read};
use serde::de::{DeserializeOwned, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::json;

use crate::support::{AMPLE, assert_object_only, read_as};

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct S {
    id: String,
    n: u8,
}

fn s() -> S {
    S {
        id: "a".to_owned(),
        n: 1,
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(deny_unknown_fields)]
struct X {
    x: u8,
}

const X1: X = X { x: 1 };

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
enum E {
    A { x: u8 },
    N(X),
    Pair(X, u8),
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
struct Newtype(X);

#[derive(Clone, Debug, PartialEq, Deserialize)]
struct Pair(X, u8);

type Map<T> = BTreeMap<String, T>;

fn map<T>(value: T) -> Map<T> {
    BTreeMap::from([("k".to_owned(), value)])
}

#[test]
fn an_array_for_a_struct_is_refused() {
    let arrays = [r#"["a",1]"#, r#"["a"]"#, r#"["a",1,2]"#, r#"[1,"a"]"#, "[]"];
    assert_object_only(&s(), r#"{"id":"a","n":1}"#, &arrays);
}

#[test]
fn an_array_for_a_struct_that_takes_unknown_fields_is_refused() {
    #[derive(Clone, Debug, PartialEq, Deserialize)]
    struct Open {
        id: String,
        n: u8,
    }
    let S { id, n } = s();
    let object = r#"{"id":"a","n":1}"#;
    assert_object_only(&Open { id, n }, object, &[r#"["a",1]"#]);
}

#[test]
fn an_array_for_a_struct_with_defaults_is_refused_even_when_empty() {
    #[derive(Clone, Debug, Default, PartialEq, Deserialize)]
    #[serde(deny_unknown_fields, default)]
    struct Defaults {
        id: String,
        n: u8,
    }
    assert_object_only(&Defaults::default(), "{}", &["[]", r#"["a"]"#]);
}

#[test]
fn an_array_for_a_struct_without_fields_is_refused() {
    #[derive(Clone, Debug, PartialEq, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Empty {}
    assert_object_only(&Empty {}, "{}", &["[]"]);
}

#[test]
fn an_array_for_the_fields_of_a_variant_is_refused() {
    assert_object_only(&E::A { x: 1 }, r#"{"A":{"x":1}}"#, &[r#"{"A":[1]}"#]);
    assert_object_only(&E::N(X1), r#"{"N":{"x":1}}"#, &[r#"{"N":[1]}"#]);
    let pair = r#"{"Pair":[{"x":1},2]}"#;
    assert_object_only(&E::Pair(X1, 2), pair, &[r#"{"Pair":[[1],2]}"#]);
    let result: Result<X, u8> = Ok(X1);
    assert_object_only(&result, r#"{"Ok":{"x":1}}"#, &[r#"{"Ok":[1]}"#]);
}

#[test]
fn an_array_for_a_struct_is_refused_inside_every_container() {
    assert_object_only(&Some(X1), r#"{"x":1}"#, &["[1]"]);
    assert_object_only(&Box::new(X1), r#"{"x":1}"#, &["[1]"]);
    assert_object_only(&Newtype(X1), r#"{"x":1}"#, &["[1]"]);
    assert_object_only(&vec![X1], r#"[{"x":1}]"#, &["[[1]]"]);
    assert_object_only(&(X1, 2_u8), r#"[{"x":1},2]"#, &["[[1],2]"]);
    assert_object_only(&Pair(X1, 2), r#"[{"x":1},2]"#, &["[[1],2]"]);
    assert_object_only(&map(X1), r#"{"k":{"x":1}}"#, &[r#"{"k":[1]}"#]);
    let mixed = vec![None, Some(map(E::A { x: 1 }))];
    let object = r#"[null,{"k":{"A":{"x":1}}}]"#;
    assert_object_only(&mixed, object, &[r#"[null,{"k":{"A":[1]}}]"#]);
}

#[test]
fn an_array_for_a_struct_is_refused_behind_two_options() {
    let twice: Option<Option<X>> = Some(Some(X1));
    assert_object_only(&twice, r#"{"x":1}"#, &["[1]"]);
}

#[test]
fn an_array_for_a_struct_is_refused_behind_the_attributes_of_serde() {
    #[derive(Clone, Debug, PartialEq, Deserialize)]
    #[serde(transparent)]
    struct Transparent {
        inner: X,
    }
    #[derive(Clone, Debug, PartialEq, Deserialize)]
    #[serde(try_from = "X")]
    struct Checked(u8);
    impl TryFrom<X> for Checked {
        type Error = &'static str;
        fn try_from(X { x }: X) -> Result<Self, Self::Error> {
            (x > 0).then_some(Self(x)).ok_or("zero")
        }
    }
    #[derive(Clone, Debug, PartialEq, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct With {
        #[serde(deserialize_with = "number")]
        i: u8,
    }
    fn number<'de, D: Deserializer<'de>>(input: D) -> Result<u8, D::Error> {
        X::deserialize(input).map(|X { x }| x)
    }

    assert_object_only(&Transparent { inner: X1 }, r#"{"x":1}"#, &["[1]"]);
    assert_object_only(&Checked(1), r#"{"x":1}"#, &["[1]"]);
    assert_object_only(&With { i: 1 }, r#"{"i":{"x":1}}"#, &[r#"{"i":[1]}"#]);
}

#[test]
fn an_array_for_a_struct_is_refused_under_a_key_of_any_type() {
    #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
    struct Name(String);
    #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
    enum Known {
        #[serde(rename = "k")]
        K,
    }
    let (object, array) = (r#"{"k":{"x":1}}"#, r#"{"k":[1]}"#);
    let by_name = BTreeMap::from([(Name("k".to_owned()), X1)]);
    assert_object_only(&by_name, object, &[array]);
    assert_object_only(&BTreeMap::from([(Known::K, X1)]), object, &[array]);
}

#[test]
fn an_array_for_a_struct_of_std_is_refused() {
    let duration = r#"{"secs":1,"nanos":2}"#;
    assert_object_only(&Duration::new(1, 2), duration, &["[1,2]"]);
    let range: Range<u8> = 1..2;
    assert_object_only(&range, r#"{"start":1,"end":2}"#, &["[1,2]"]);
}

#[test]
fn an_array_for_the_arguments_of_a_call_is_refused() {
    let call = ("m".to_owned(), s(), "c0".to_owned());
    let object = r#"["m",{"id":"a","n":1},"c0"]"#;
    assert_object_only(&call, object, &[r#"["m",["a",1],"c0"]"#]);
}

#[test]
fn an_array_for_a_map_is_refused() {
    assert_object_only(&map(1_u8), r#"{"k":1}"#, &["[]", r#"[["k",1]]"#]);
}

/// The type of the fuzz target `strict_json`.
#[test]
fn the_fuzz_seed_as_array_is_refused() {
    #[derive(Debug, PartialEq, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Node {
        id: String,
        small: u8,
        big: i64,
        error: Option<ErrorName>,
        flags: BTreeMap<String, bool>,
        parts: Vec<Node>,
    }
    let seed = |name| {
        let folder = concat!(env!("CARGO_MANIFEST_DIR"), "/fuzz/seeds/");
        std::fs::read(format!("{folder}{name}")).unwrap()
    };
    assert!(read_as::<Node>(seed("node")).is_ok());
    assert_eq!(read_as::<Node>(seed("as-array")), Err(Error::WrongShape));
}

#[test]
fn what_is_defined_as_an_array_is_read_from_one() {
    #[derive(Debug, PartialEq, Deserialize)]
    #[serde(from = "(u8, u8)")]
    struct FromPair {
        sum: u8,
    }
    impl From<(u8, u8)> for FromPair {
        fn from((a, b): (u8, u8)) -> Self {
            Self { sum: a + b }
        }
    }
    /// Asks for bytes and takes a list, which `serde_json` hands over there too.
    #[derive(Debug, PartialEq)]
    struct Bytes(Vec<u8>);
    impl<'de> Deserialize<'de> for Bytes {
        fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
            struct List;
            impl<'de> Visitor<'de> for List {
                type Value = Bytes;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("bytes")
                }
                fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<Bytes, A::Error> {
                    let mut bytes = Vec::new();
                    while let Some(byte) = list.next_element()? {
                        bytes.push(byte);
                    }
                    Ok(Bytes(bytes))
                }
            }
            input.deserialize_bytes(List)
        }
    }

    assert_eq!(read_as::<Vec<u8>>("[1,2]"), Ok(vec![1, 2]));
    assert_eq!(read_as::<Vec<u8>>("[]"), Ok(vec![]));
    assert_eq!(read_as::<Vec<X>>("[]"), Ok(vec![]));
    assert_eq!(read_as("[1,true]"), Ok((1_u8, true)));
    assert_eq!(read_as(r#"[{"x":1},2]"#), Ok(Pair(X1, 2)));
    assert_eq!(read_as(r#"{"Pair":[{"x":1},2]}"#), Ok(E::Pair(X1, 2)));
    assert_eq!(read_as("[1,2]"), Ok([1_u8, 2]));
    assert_eq!(read_as("[1,2]"), Ok(FromPair { sum: 3 }));
    assert_eq!(read_as("[1,2]"), Ok(Bytes(vec![1, 2])));
    assert_eq!(read_as("[97]"), Ok(CString::from(c"a")));
    assert_eq!(read_as("[1,2]"), Ok(json!([1, 2])));
    let call = ("m".to_owned(), s(), "c0".to_owned());
    assert_eq!(read_as(r#"["m",{"id":"a","n":1},"c0"]"#), Ok(call));
}

/// Not a promise: a derived enum reads this form too, and SCR-048 leaves that as it is.
#[test]
fn known_limit_a_variant_without_fields_is_read_from_an_object_with_null() {
    #[derive(Debug, PartialEq, Deserialize)]
    enum Unit {
        A,
    }
    assert_eq!(read_as(r#""A""#), Ok(Unit::A));
    assert_eq!(read_as(r#"{"A":null}"#), Ok(Unit::A));
    for input in [r#"{"A":[]}"#, r#"{"A":{}}"#, r#"{"A":1}"#] {
        assert_eq!(read_as::<Unit>(input), Err(Error::WrongShape), "{input}");
    }
}

#[test]
fn a_128_bit_integer_keeps_its_value() {
    let (least, greatest) = (i128::MIN, u128::MAX);
    assert_eq!(
        read_as("-170141183460469231731687303715884105728"),
        Ok(least)
    );
    assert_eq!(
        read_as("340282366920938463463374607431768211455"),
        Ok(greatest)
    );
}

/// `serde` reads an address from its text only where the format says that people read it.
#[test]
fn a_type_still_learns_that_json_is_text() {
    assert_eq!(read_as(r#""127.0.0.1""#), Ok(Ipv4Addr::LOCALHOST));
}

#[test]
fn a_type_that_reads_nothing_is_refused() {
    #[derive(Debug, PartialEq)]
    struct Nothing;
    impl<'de> Deserialize<'de> for Nothing {
        fn deserialize<D: Deserializer<'de>>(_: D) -> Result<Self, D::Error> {
            Ok(Self)
        }
    }
    for input in ["1", "{}", "[1,2]"] {
        assert_eq!(read_as::<Nothing>(input), Err(Error::WrongShape), "{input}");
    }
}

#[test]
fn inv_5_a_limit_is_named_before_the_array() {
    let cases = [
        (Budget { items: 0, ..AMPLE }, Error::ItemsSpent),
        (Budget { depth: 0, ..AMPLE }, Error::DepthSpent),
        (Budget { bytes: 2, ..AMPLE }, Error::BytesSpent),
        (AMPLE, Error::WrongShape),
    ];
    for (mut budget, expected) in cases {
        assert_eq!(read::<X>(b"[1]", &mut budget), Err(expected));
    }
}

#[test]
fn a_key_given_twice_is_named_before_the_array() {
    let input = |last| format!(r#"[{{"x":1,"{last}":2}}]"#);
    assert_eq!(read_as::<X>(input("y")), Err(Error::WrongShape));
    assert_eq!(read_as::<X>(input("x")), Err(Error::DuplicateKey));
}

#[test]
fn inv_5_a_refused_array_spends_what_the_scan_read() {
    let mut budget = Budget {
        bytes: 10,
        items: 5,
        depth: 3,
    };
    let result = read::<S>(br#"["a",1]"#, &mut budget);
    assert_eq!(result, Err(Error::WrongShape));
    let left = Budget {
        bytes: 3,
        items: 3,
        depth: 3,
    };
    assert_eq!(budget, left);
}

#[test]
fn inv_7_a_refused_array_is_not_repeated() {
    let marker = "canary7f3a";
    for input in [
        format!(r#"["{marker}",1]"#),
        format!(r#"[{{"{marker}":1}}]"#),
    ] {
        let error = read_as::<S>(input).unwrap_err();
        assert_eq!(error, Error::WrongShape);
        let text = format!("{error:?} {error:#?} {error}");
        assert!(!text.contains(marker), "{text}");
    }
}

/// `serde_json` stops at 128 levels. The wrapper adds frames to each level, not levels.
#[test]
fn inv_5_127_levels_are_read_and_128_are_not() {
    #[derive(Debug, PartialEq, Deserialize)]
    struct List(Vec<List>);
    #[derive(Debug, PartialEq, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Link {
        next: Option<Box<Link>>,
    }
    fn deep<T: DeserializeOwned>(input: &str) -> Result<T, Error> {
        let mut budget = Budget {
            depth: usize::MAX,
            ..AMPLE
        };
        read(input.as_bytes(), &mut budget)
    }
    fn assert_stops_at_128<T: DeserializeOwned + Debug + PartialEq>(open: &str, close: &str) {
        let nest = |levels: usize| {
            let (first, last) = (&open[..1], &close[..1]);
            let outer = levels - 1;
            open.repeat(outer) + first + last + &close.repeat(outer)
        };
        assert!(deep::<T>(&nest(127)).is_ok());
        assert_eq!(deep::<T>(&nest(128)), Err(Error::Malformed));
    }
    assert_stops_at_128::<List>("[", "]");
    assert_stops_at_128::<Link>(r#"{"next":"#, "}");
}
