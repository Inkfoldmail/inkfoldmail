//! The types that `serde` first stores and then reads from its own copy (SCR-048). This is the one file whose
//! types break the first point of "No array for an object" in the documentation of the crate, on purpose: a
//! search of the workspace for these attributes leaves this file out.

use inkfold_wire::Error;
use serde::Deserialize;

use crate::support::{assert_object_only, read_as};

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct X {
    x: u8,
}

const X1: X = X { x: 1 };

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(tag = "t", content = "c", deny_unknown_fields)]
enum Adjacent {
    A { x: u8 },
    N(X),
}

#[derive(Debug, PartialEq, Deserialize)]
#[serde(tag = "t")]
enum Internal {
    A { x: u8 },
    N(X),
    B { i: X },
}

#[derive(Debug, PartialEq, Deserialize)]
#[serde(untagged)]
enum Untagged {
    N(X),
    B { i: X },
}

#[derive(Debug, PartialEq, Deserialize)]
struct Inner {
    i: X,
}

#[derive(Debug, PartialEq, Deserialize)]
struct Flat {
    a: u8,
    #[serde(flatten)]
    rest: Inner,
}

#[derive(Debug, PartialEq, Deserialize)]
enum OneUntagged {
    A {
        x: u8,
    },
    #[serde(untagged)]
    Other(u8),
}

/// Nothing is stored here: the wrapper is still in place.
#[test]
fn an_adjacently_tagged_enum_is_not_read_from_an_array_when_its_tag_comes_first() {
    let a = r#"{"t":"A","c":{"x":1}}"#;
    let arrays = [r#"["A",{"x":1}]"#, r#"{"t":"A","c":[1]}"#];
    assert_object_only(&Adjacent::A { x: 1 }, a, &arrays);
    let n = r#"{"t":"N","c":{"x":1}}"#;
    assert_object_only(&Adjacent::N(X1), n, &[r#"{"t":"N","c":[1]}"#]);
}

/// Not a promise: the rule on types in the crate documentation, "No array for an object", rules these types
/// out. When this fails, change it there too.
#[test]
fn known_limit_a_type_that_the_rule_on_types_forbids_is_read_from_an_array() {
    fn assert_both<T: for<'de> Deserialize<'de> + std::fmt::Debug + PartialEq>(
        value: &T,
        object: &str,
        array: &str,
    ) {
        for input in [object, array] {
            assert_eq!(read_as::<T>(input).as_ref(), Ok(value), "{input}");
        }
    }

    let content_first = r#"{"c":{"x":1},"t":"N"}"#;
    assert_both(&Adjacent::N(X1), content_first, r#"{"c":[1],"t":"N"}"#);
    assert_both(&Internal::A { x: 1 }, r#"{"t":"A","x":1}"#, r#"["A",1]"#);
    assert_both(&Internal::N(X1), r#"{"t":"N","x":1}"#, r#"["N",1]"#);
    let b = Internal::B { i: X1 };
    assert_both(&b, r#"{"t":"B","i":{"x":1}}"#, r#"{"t":"B","i":[1]}"#);
    assert_both(&Untagged::N(X1), r#"{"x":1}"#, "[1]");
    assert_both(&Untagged::B { i: X1 }, r#"{"i":{"x":1}}"#, r#"{"i":[1]}"#);
    let flat = Flat {
        a: 1,
        rest: Inner { i: X1 },
    };
    assert_both(&flat, r#"{"a":1,"i":{"x":1}}"#, r#"{"a":1,"i":[1]}"#);
    let ordinary = OneUntagged::A { x: 1 };
    assert_both(&ordinary, r#"{"A":{"x":1}}"#, r#"{"A":[1]}"#);
    assert_eq!(read_as("1"), Ok(OneUntagged::Other(1)));
    assert_eq!(read_as::<OneUntagged>("[1]"), Err(Error::WrongShape));
}
