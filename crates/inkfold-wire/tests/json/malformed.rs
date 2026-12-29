use inkfold_wire::Error;
use serde::Deserialize;
use serde::de::IgnoredAny;

use crate::support::{Lax, read_as};

/// The string is read into the type, so that both ways are seen: this one and [`Lax`], which skips it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Text {
    #[expect(dead_code, reason = "only read")]
    new: String,
}

fn assert_malformed(input: impl AsRef<[u8]>) {
    let input = input.as_ref();
    let result = read_as::<IgnoredAny>(input);
    assert_eq!(result.err(), Some(Error::Malformed), "{input:?}");
}

/// Refused as a string that is read and as a string that the type skips. The control differs in the string.
fn assert_malformed_string(string: &[u8]) {
    let around = |head: &str, string: &[u8]| [head.as_bytes(), string, b"\"}"].concat();
    let (read, skipped) = (r#"{"new":""#, r#"{"id":"","new":""#);
    assert!(read_as::<Text>(around(read, b"x")).is_ok());
    assert!(read_as::<Lax>(around(skipped, b"x")).is_ok());
    let result = read_as::<Text>(around(read, string));
    assert_eq!(result.err(), Some(Error::Malformed), "{string:?}");
    let result = read_as::<Lax>(around(skipped, string));
    assert_eq!(result, Err(Error::Malformed), "{string:?}");
}

#[test]
fn bytes_after_the_value_are_refused() {
    assert!(read_as::<IgnoredAny>("{} \r\n\t").is_ok());
    for input in ["{}x", "{}{}", "1 2", "{},", "[]]", "{}\0", "null/**/"] {
        assert_malformed(input);
    }
}

#[test]
fn a_byte_order_mark_is_refused() {
    assert!(read_as::<IgnoredAny>("{}").is_ok());
    assert_malformed("\u{feff}{}");
    assert_malformed(b"\xff\xfe{\0}\0");
    assert_malformed(b"\0{\0}");
}

#[test]
fn bytes_that_are_not_utf_8_are_refused() {
    assert_malformed_string(b"\xff");
    // An overlong slash, a surrogate in UTF-8, and a character that is cut off.
    assert_malformed_string(b"\xc0\xaf");
    assert_malformed_string(b"\xed\xa0\x80");
    assert_malformed_string(b"\xe2\x82");
    assert_malformed(b"{\"\xff\":1}");
}

#[test]
fn a_lone_surrogate_is_refused() {
    let pair = read_as::<String>(r#""\ud83d\ude00""#);
    assert_eq!(pair.as_deref(), Ok("\u{1f600}"));
    for string in [
        r"\ud83d",
        r"\ude00",
        r"\ude00\ud83d",
        r"\ud83dx",
        r"\ud83d\u0041",
    ] {
        assert_malformed_string(string.as_bytes());
    }
    assert_malformed(r#"{"\ud83d":1}"#);
}

#[test]
fn what_is_not_json_is_refused() {
    for input in [
        "",
        " ",
        "{",
        "[1",
        "\"a",
        "[1,]",
        "{\"a\":1,}",
        "{a:1}",
        "{'a':1}",
        "{1:1}",
        "{\"a\" 1}",
        "//\n1",
        "NaN",
        "Infinity",
        "01",
        "+1",
        ".5",
        "1.",
        "0x1",
        "True",
        "\"\n\"",
        r#""\x""#,
    ] {
        assert_malformed(input);
    }
}

#[test]
fn a_number_beyond_every_type_is_refused_even_where_it_is_skipped() {
    assert!(read_as::<Lax>(r#"{"id":"","new":1e308}"#).is_ok());
    assert_malformed(r#"{"id":"","new":1e309}"#);
}
