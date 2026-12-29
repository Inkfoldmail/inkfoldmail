#![forbid(unsafe_code)]
//! The eight types whose JSON is a string, against the table "Examples and refused inputs" of SCR-053. Texts
//! and values are written out here and not made with the crate.

use std::collections::BTreeMap;
use std::fmt::Debug;

use inkfold_wire::{
    AccountId, BlobId, Budget, Bytes, DeviceId, EmailId, Error, FixedBytes, MailboxId, State, read,
    write,
};
use proptest::collection::vec;
use proptest::prelude::*;
use proptest::sample::Index;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

const AMPLE: Budget = Budget {
    bytes: 1 << 20,
    items: 1 << 10,
    depth: 10,
};

const ACCOUNT: &str = "00010203-0405-0607-0809-0a0b0c0d0e0f";
const ACCOUNT_BYTES: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
const BLOB: &str = "b9f00102030405060708090a0b0c0d0e";
const BLOB_BYTES: [u8; 16] = [
    0xb9, 0xf0, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
];

/// The two inherent functions, so that one test can go over all eight types.
trait Text: Clone + Debug + PartialEq + Serialize + DeserializeOwned {
    fn text(&self) -> String;
    fn parse(text: &str, budget: &mut Budget) -> Result<Self, Error>;
}

macro_rules! text {
    ($($type:ty)*) => {$(
        impl Text for $type {
            fn text(&self) -> String {
                self.to_text()
            }
            fn parse(text: &str, budget: &mut Budget) -> Result<Self, Error> {
                Self::from_text(text, budget)
            }
        }
    )*};
}

text! {
    AccountId BlobId DeviceId EmailId MailboxId State Bytes
    FixedBytes<0> FixedBytes<1> FixedBytes<3> FixedBytes<64>
}

/// Runs a generic test for each of the eight types.
macro_rules! for_each_type {
    ($test:ident) => {
        $test::<AccountId>();
        $test::<BlobId>();
        $test::<DeviceId>();
        $test::<EmailId>();
        $test::<MailboxId>();
        $test::<State>();
        $test::<Bytes>();
        $test::<FixedBytes<64>>();
    };
}

fn read_as<T: DeserializeOwned>(input: &str) -> Result<T, Error> {
    read(input.as_bytes(), &mut AMPLE.clone())
}

fn parse<T: Text>(text: &str) -> Result<T, Error> {
    T::parse(text, &mut AMPLE.clone())
}

/// `cfg(test)` is always on here. Clippy allows `unwrap` in a helper only where it sees that.
#[cfg(test)]
fn written<T: Serialize>(value: &T) -> String {
    String::from_utf8(write(value).unwrap()).unwrap()
}

#[cfg(test)]
fn email(number: i64) -> EmailId {
    EmailId::try_from(number).unwrap()
}

#[cfg(test)]
fn mailbox(number: i64) -> MailboxId {
    MailboxId::try_from(number).unwrap()
}

#[cfg(test)]
fn state(number: i64) -> State {
    State::try_from(number).unwrap()
}

fn escaped(text: &str) -> String {
    text.chars()
        .map(|c| format!("\\u{:04x}", u32::from(c)))
        .collect::<Vec<_>>()
        .concat()
}

fn assert_accepted<T: Text>(rows: &[(&str, T)]) {
    for (text, value) in rows {
        let json = format!("\"{text}\"");
        assert_eq!(read_as::<T>(&json).as_ref(), Ok(value), "{text}");
        let spelled = format!("\"{}\"", escaped(text));
        assert_eq!(read_as::<T>(&spelled).as_ref(), Ok(value), "{spelled}");
        assert_eq!(parse::<T>(text).as_ref(), Ok(value), "{text}");
        assert_eq!(written(value), json);
        assert_eq!(value.text(), *text);
    }
}

#[cfg(test)]
fn assert_refused<T: Text>(texts: &[&str]) {
    for text in texts {
        let json = serde_json::to_string(text).unwrap();
        assert_eq!(read_as::<T>(&json), Err(Error::WrongShape), "{json}");
        assert_eq!(parse::<T>(text), Err(Error::WrongShape), "{text}");
    }
}

fn assert_key<T: Text + Ord>(rows: &[(&str, T)]) {
    for (text, value) in rows {
        let json = format!("{{\"{text}\":true}}");
        let map = BTreeMap::from([(value.clone(), true)]);
        assert_eq!(read_as::<BTreeMap<T, bool>>(&json).as_ref(), Ok(&map));
        assert_eq!(written(&map), json);
    }
}

#[cfg(test)]
fn assert_no_key<T: Text + Ord>(texts: &[&str]) {
    for text in texts {
        let json = format!("{{{}:true}}", serde_json::to_string(text).unwrap());
        let read = read_as::<BTreeMap<T, bool>>(&json);
        assert_eq!(read, Err(Error::WrongShape), "{json}");
    }
}

const NO_ACCOUNT: [&str; 18] = [
    "00010203-0405-0607-0809-0A0B0C0D0E0F",
    "000102030405060708090a0b0c0d0e0f",
    "{00010203-0405-0607-0809-0a0b0c0d0e0f}",
    " 00010203-0405-0607-0809-0a0b0c0d0e0f",
    "00010203-0405-0607-0809-0a0b0c0d0e0",
    "00010203-0405-0607-0809-0a0b0c0d0e0f0",
    // Each of the four hyphens one place on.
    "000102030-405-0607-0809-0a0b0c0d0e0f",
    "00010203-04050-607-0809-0a0b0c0d0e0f",
    "00010203-0405-06070-809-0a0b0c0d0e0f",
    "00010203-0405-0607-08090-a0b0c0d0e0f",
    // A digit in the place of each hyphen, and nothing else wrong.
    "00010203a0405-0607-0809-0a0b0c0d0e0f",
    "00010203-0405a0607-0809-0a0b0c0d0e0f",
    "00010203-0405-0607a0809-0a0b0c0d0e0f",
    "00010203-0405-0607-0809a0a0b0c0d0e0f",
    "00010203-0405-0607-0809-0a0b0c0d0e0g",
    "a1",
    "install",
    "",
];

const NO_BLOB: [&str; 14] = [
    "B9F00102030405060708090A0B0C0D0E",
    "b9f00102030405060708090a0b0c0d0",
    "b9f00102030405060708090a0b0c0d0e0",
    "b9f00102-0304-0506-0708-090a0b0c0d0e",
    // 32 characters, so that only the sign or the letter is wrong.
    "0xf00102030405060708090a0b0c0d0e",
    "+9f00102030405060708090a0b0c0d0e",
    "b9f00102030405060708090a0b0c0d+e",
    "b9f00102030405060708090a0b0c0d0g",
    // The neighbours of the digits and the letters.
    "b9f00102030405060708090a0b0c0d0/",
    "b9f00102030405060708090a0b0c0d0:",
    "b9f00102030405060708090a0b0c0d0`",
    "0xb9f00102030405060708090a0b0c0d0e",
    "#k1",
    "",
];

const NO_EMAIL: [&str; 23] = [
    "e",
    "e0",
    "e07",
    "e7q",
    "E1",
    "7Q",
    "m1",
    "e1W",
    "e+1",
    "e-1",
    "e 1",
    "e7Q=",
    "#k1",
    "e8000000000000",
    "eG000000000000",
    "eG000000000001",
    "e10000000000000",
    "e\u{661}",
    "",
    "e1/",
    "e1:",
    "e1@",
    "\u{e9}1",
];

const NO_MAILBOX: [&str; 5] = ["m0", "m01", "M1", "e1", ""];

const NO_STATE: [&str; 13] = [
    "s",
    "s00",
    "s04K2",
    "s4k2",
    "S4K2",
    "4K2",
    "s4K2=",
    "sW",
    "e1",
    "s8000000000000",
    "sG000000000000",
    "sVVVVVVVVVVVVV",
    "",
];

#[cfg(test)]
fn emails() -> [(&'static str, EmailId); 5] {
    [
        ("e1", email(1)),
        ("eV", email(31)),
        ("e10", email(32)),
        ("e7Q", email(250)),
        ("e7VVVVVVVVVVVV", email(9_223_372_036_854_775_807)),
    ]
}

#[cfg(test)]
fn states() -> [(&'static str, State); 5] {
    [
        ("s0", state(0)),
        ("s91", state(289)),
        ("s4K2", state(4738)),
        ("s80000000000", state(9_007_199_254_740_992)),
        ("s7VVVVVVVVVVVV", state(9_223_372_036_854_775_807)),
    ]
}

#[test]
fn an_account_id_is_hexadecimal_with_hyphens() {
    assert_accepted(&[(ACCOUNT, AccountId(ACCOUNT_BYTES))]);
    assert_refused::<AccountId>(&NO_ACCOUNT);
}

#[test]
fn a_blob_id_and_a_device_id_are_hexadecimal_without_hyphens() {
    assert_accepted(&[(BLOB, BlobId(BLOB_BYTES))]);
    assert_accepted(&[(BLOB, DeviceId(BLOB_BYTES))]);
    assert_refused::<BlobId>(&NO_BLOB);
    assert_refused::<DeviceId>(&NO_BLOB);
}

#[test]
fn an_email_id_and_a_mailbox_id_are_a_letter_and_a_number() {
    assert_accepted(&emails());
    assert_refused::<EmailId>(&NO_EMAIL);
    assert_accepted(&[("m1", mailbox(1))]);
    assert_refused::<MailboxId>(&NO_MAILBOX);
}

#[test]
fn a_state_is_a_letter_and_a_number() {
    assert_accepted(&states());
    assert_refused::<State>(&NO_STATE);
}

/// RFC 4648, table 4.
#[test]
fn each_digit_has_its_value() {
    for (value, digit) in (0..).zip("0123456789ABCDEFGHIJKLMNOPQRSTUV".chars()) {
        assert_accepted(&[(&format!("s1{digit}"), state(32 + value))]);
    }
}

#[test]
fn bytes_are_base64url_without_padding() {
    let rows: [(&str, &[u8]); 6] = [
        ("", &[]),
        ("AA", &[0x00]),
        ("VkUB", &[0x56, 0x45, 0x01]),
        ("VkUBAA", &[0x56, 0x45, 0x01, 0x00]),
        ("____", &[0xff, 0xff, 0xff]),
        ("-_8", &[0xfb, 0xff]),
    ];
    assert_accepted(&rows.map(|(text, bytes)| (text, Bytes(bytes.to_vec()))));
    assert_refused::<Bytes>(&[
        "A",
        "AAAAA",
        "AB",
        "VkV",
        "AA==",
        "VkUB=",
        "Vk+/",
        "Vk UB",
        "VkUB\n",
        "Vk\u{e9}B",
    ]);
}

/// RFC 4648, section 10, without the padding.
#[test]
fn the_test_vectors_of_the_rfc_are_met() {
    let rows = [
        ("", ""),
        ("Zg", "f"),
        ("Zm8", "fo"),
        ("Zm9v", "foo"),
        ("Zm9vYg", "foob"),
        ("Zm9vYmE", "fooba"),
        ("Zm9vYmFy", "foobar"),
    ];
    assert_accepted(&rows.map(|(text, bytes)| (text, Bytes(bytes.as_bytes().to_vec()))));
}

/// RFC 4648, table 2: 48 bytes that hold every letter in its order.
#[test]
fn each_letter_has_its_value() {
    let letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let bytes = [
        0x00, 0x10, 0x83, 0x10, 0x51, 0x87, 0x20, 0x92, 0x8b, 0x30, 0xd3, 0x8f, 0x41, 0x14, 0x93,
        0x51, 0x55, 0x97, 0x61, 0x96, 0x9b, 0x71, 0xd7, 0x9f, 0x82, 0x18, 0xa3, 0x92, 0x59, 0xa7,
        0xa2, 0x9a, 0xab, 0xb2, 0xdb, 0xaf, 0xc3, 0x1c, 0xb3, 0xd3, 0x5d, 0xb7, 0xe3, 0x9e, 0xbb,
        0xf3, 0xdf, 0xbf,
    ];
    assert_accepted(&[(letters, Bytes(bytes.to_vec()))]);
}

#[test]
fn a_raw_line_break_in_a_string_is_not_json() {
    assert_eq!(read_as::<Bytes>("\"VkUB\n\""), Err(Error::Malformed));
}

#[test]
fn bytes_of_a_fixed_length_have_no_other() {
    let text = "A".repeat(86);
    assert_accepted(&[(&text, FixedBytes([0; 64]))]);
    let mut last = [0; 64];
    last[63] = 1;
    let text = "A".repeat(85) + "Q";
    assert_accepted(&[(&text, FixedBytes(last))]);

    // Of 0, 62, 63, 65 and 66 bytes, and one that no bytes have. All but the last are texts of `Bytes`.
    for length in [0, 83, 84, 87, 88] {
        let text = "A".repeat(length);
        assert!(parse::<Bytes>(&text).is_ok(), "{length}");
        assert_refused::<FixedBytes<64>>(&[&text]);
    }
    assert_refused::<FixedBytes<64>>(&[&"A".repeat(85)]);

    assert_accepted(&[("", FixedBytes([]))]);
    assert_refused::<FixedBytes<0>>(&["AA"]);
}

#[test]
fn a_value_that_is_no_string_is_refused() {
    fn check<T: Text>() {
        for input in [
            "null",
            "7",
            "[0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15]",
            r#"["e7Q"]"#,
            "{}",
        ] {
            assert_eq!(read_as::<T>(input), Err(Error::WrongShape), "{input}");
        }
    }
    for_each_type!(check);
}

#[test]
fn the_ids_and_the_state_are_keys_of_a_map() {
    assert_key(&[(ACCOUNT, AccountId(ACCOUNT_BYTES))]);
    assert_key(&[(BLOB, BlobId(BLOB_BYTES))]);
    assert_key(&[(BLOB, DeviceId(BLOB_BYTES))]);
    assert_key(&emails());
    assert_key(&[("m1", mailbox(1))]);
    assert_key(&states());

    assert_no_key::<AccountId>(&NO_ACCOUNT);
    assert_no_key::<BlobId>(&NO_BLOB);
    assert_no_key::<DeviceId>(&NO_BLOB);
    assert_no_key::<EmailId>(&NO_EMAIL);
    assert_no_key::<MailboxId>(&NO_MAILBOX);
    assert_no_key::<State>(&NO_STATE);
}

/// By number and not by text, in which `e10` comes before `e2`.
#[test]
fn numbered_ids_and_states_are_ordered_by_number() {
    let json = |letter: char| format!(r#"{{"{letter}2":true,"{letter}10":true}}"#);
    let emails = BTreeMap::from([(email(32), true), (email(2), true)]);
    assert_eq!(written(&emails), json('e'));
    let mailboxes = BTreeMap::from([(mailbox(32), true), (mailbox(2), true)]);
    assert_eq!(written(&mailboxes), json('m'));
    let states = BTreeMap::from([(state(32), true), (state(2), true)]);
    assert_eq!(written(&states), json('s'));
}

#[test]
fn a_key_given_twice_in_two_spellings_is_refused() {
    let twice = r#"{"e7Q":true,"\u00657Q":true}"#;
    let read = read_as::<BTreeMap<EmailId, bool>>(twice);
    assert_eq!(read, Err(Error::DuplicateKey));
}

#[test]
fn an_id_of_one_kind_is_no_id_of_another() {
    assert_refused::<EmailId>(&["m1", "s1", ACCOUNT, BLOB]);
    assert_refused::<MailboxId>(&["e1", "s1", ACCOUNT, BLOB]);
    assert_refused::<State>(&["e1", "m1", ACCOUNT, BLOB]);
    assert_refused::<AccountId>(&[BLOB, "e1"]);
    assert_refused::<BlobId>(&[ACCOUNT, "e1"]);
    assert_refused::<DeviceId>(&[ACCOUNT, "e1"]);
}

#[test]
fn a_number_out_of_range_makes_no_id_and_no_state() {
    for number in [0, -1, i64::MIN] {
        assert_eq!(EmailId::try_from(number), Err(Error::WrongShape));
        assert_eq!(MailboxId::try_from(number), Err(Error::WrongShape));
    }
    for number in [1, i64::MAX] {
        assert_eq!(EmailId::try_from(number).map(EmailId::get), Ok(number));
        assert_eq!(MailboxId::try_from(number).map(MailboxId::get), Ok(number));
    }
    for number in [-1, i64::MIN] {
        assert_eq!(State::try_from(number), Err(Error::WrongShape));
    }
    for number in [0, i64::MAX] {
        assert_eq!(State::try_from(number).map(State::get), Ok(number));
    }
}

#[test]
fn inv_5_a_text_is_charged_by_its_length() {
    fn check<T: Text>(accepted: &str) {
        // The second is refused by every type, the third is not ASCII: the length is that of the bytes.
        for (text, ok) in [(accepted, true), ("canary=7f3a", false), ("\u{e9}", false)] {
            let mut short = Budget {
                bytes: text.len() - 1,
                items: 3,
                depth: 2,
            };
            let before = short;
            assert_eq!(T::parse(text, &mut short), Err(Error::BytesSpent));
            assert_eq!(short, before);

            let mut enough = Budget {
                bytes: text.len(),
                ..before
            };
            let read = T::parse(text, &mut enough);
            assert_eq!(read.as_ref().err(), (!ok).then_some(&Error::WrongShape));
            assert_eq!(enough, Budget { bytes: 0, ..before });
        }
    }
    check::<AccountId>(ACCOUNT);
    check::<BlobId>(BLOB);
    check::<DeviceId>(BLOB);
    check::<EmailId>("e7Q");
    check::<MailboxId>("m1");
    check::<State>("s4K2");
    check::<Bytes>("VkUB");
    check::<FixedBytes<64>>(&"A".repeat(86));
}

#[test]
fn inv_5_inside_read_a_text_is_charged_once() {
    #[derive(Debug, PartialEq, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Two {
        id: EmailId,
        body: Bytes,
    }
    for (input, expected) in [
        (
            r#"{"id":"e7Q","body":"VkUB"}"#,
            Ok(Two {
                id: email(250),
                body: Bytes(vec![0x56, 0x45, 0x01]),
            }),
        ),
        (r#"{"id":"e07","body":"VkUB"}"#, Err(Error::WrongShape)),
    ] {
        let mut budget = Budget {
            bytes: input.len() + 5,
            items: 7,
            depth: 1,
        };
        assert_eq!(read::<Two>(input.as_bytes(), &mut budget), expected);
        let left = Budget {
            bytes: 5,
            items: 5,
            depth: 1,
        };
        assert_eq!(budget, left);
    }
}

/// For a refused text. For a value that is no string only the error of `read` is promised: the message of
/// `serde` quotes a number.
#[test]
fn inv_7_no_error_shows_the_text() {
    fn check<T: Text>() {
        // Alone, behind each letter, and at the length of each kind of id.
        for text in [
            "canary=7f3a",
            "ecanary=7f3a",
            "mcanary=7f3a",
            "scanary=7f3a",
            "canary=7f3acanary=7f3acanary=7f3",
            "canary=7-ary=-ary=-ary=-canary=7f3aa",
        ] {
            let json = format!("\"{text}\"");
            let read = read_as::<T>(&json).unwrap_err();
            let parsed = parse::<T>(text).unwrap_err();
            let plain = serde_json::from_str::<T>(&json).unwrap_err();
            for shown in [
                format!("{read:?} {read}"),
                format!("{parsed:?} {parsed}"),
                format!("{plain:?} {plain}"),
            ] {
                assert!(!shown.contains("ary="), "{shown}");
                assert!(!shown.contains("7f3"), "{shown}");
            }
        }
        let number = read_as::<T>("73577357").unwrap_err();
        assert!(!format!("{number:?} {number}").contains("7357"));
    }
    for_each_type!(check);
}

#[test]
fn inv_7_the_debug_text_is_the_name_of_the_type() {
    for byte in [0x00, 0xb9] {
        assert_eq!(format!("{:?}", AccountId([byte; 16])), "AccountId");
        assert_eq!(format!("{:?}", BlobId([byte; 16])), "BlobId");
        assert_eq!(format!("{:?}", DeviceId([byte; 16])), "DeviceId");
        assert_eq!(format!("{:?}", Bytes(vec![byte; 3])), "Bytes");
        assert_eq!(format!("{:?}", FixedBytes([byte; 64])), "FixedBytes");
    }
    for number in [1, 250] {
        assert_eq!(format!("{:?}", email(number)), "EmailId");
        assert_eq!(format!("{:?}", mailbox(number)), "MailboxId");
        assert_eq!(format!("{:?}", state(number)), "State");
    }
}

fn assert_same<T: Text>(value: &T) -> Result<(), TestCaseError> {
    prop_assert_eq!(&read_as::<T>(&written(value)), &Ok(value.clone()));
    prop_assert_eq!(&parse::<T>(&value.text()), &Ok(value.clone()));
    Ok(())
}

fn assert_one_spelling<T: Text>(text: &str) -> Result<(), TestCaseError> {
    if let Ok(value) = parse::<T>(text) {
        prop_assert_eq!(value.text(), text);
    }
    Ok(())
}

fn assert_one_spelling_for_each(text: &str) -> Result<(), TestCaseError> {
    assert_one_spelling::<AccountId>(text)?;
    assert_one_spelling::<BlobId>(text)?;
    assert_one_spelling::<DeviceId>(text)?;
    assert_one_spelling::<EmailId>(text)?;
    assert_one_spelling::<MailboxId>(text)?;
    assert_one_spelling::<State>(text)?;
    assert_one_spelling::<Bytes>(text)?;
    assert_one_spelling::<FixedBytes<1>>(text)?;
    assert_one_spelling::<FixedBytes<3>>(text)
}

/// One character that a text form uses, or any other.
fn character() -> impl Strategy<Value = char> {
    prop_oneof![
        4 => proptest::char::ranges(vec!['0'..='9', 'A'..='Z', 'a'..='z', '-'..='-', '_'..='_'].into()),
        1 => any::<char>(),
    ]
}

fn accepted_text() -> impl Strategy<Value = String> {
    prop_oneof![
        any::<[u8; 16]>().prop_map(|id| AccountId(id).to_text()),
        any::<[u8; 16]>().prop_map(|id| BlobId(id).to_text()),
        (1..=i64::MAX).prop_map(|number| email(number).to_text()),
        (1..=i64::MAX).prop_map(|number| mailbox(number).to_text()),
        (0..=i64::MAX).prop_map(|number| state(number).to_text()),
        (0..100_i64).prop_map(|number| state(number).to_text()),
        vec(any::<u8>(), 0..8).prop_map(|bytes| Bytes(bytes).to_text()),
    ]
}

proptest! {
    #[test]
    fn a_value_written_and_read_again_is_the_same(
        id in any::<[u8; 16]>(),
        number in 1..=i64::MAX,
        // Small numbers have short texts.
        shift in 0..62_u32,
        bytes in vec(any::<u8>(), 0..100),
        half in any::<[u8; 32]>(),
    ) {
        assert_same(&AccountId(id))?;
        assert_same(&BlobId(id))?;
        assert_same(&DeviceId(id))?;
        let number = (number >> shift).max(1);
        assert_same(&email(number))?;
        assert_same(&mailbox(number))?;
        assert_same(&state(number - 1))?;
        assert_same(&Bytes(bytes))?;
        let mut whole = [0; 64];
        whole[..32].copy_from_slice(&half);
        whole[32..].copy_from_slice(&half);
        assert_same(&FixedBytes(whole))?;
    }

    #[test]
    fn inv_5_a_random_text_never_panics_and_has_one_spelling(
        any_text in any::<String>(),
        short in vec(character(), 0..16),
    ) {
        assert_one_spelling_for_each(&any_text)?;
        assert_one_spelling_for_each(&String::from_iter(short))?;
    }

    #[test]
    fn a_text_one_character_away_has_one_spelling(
        text in accepted_text(),
        place in any::<Index>(),
        new in character(),
        change in 0..3_u8,
    ) {
        let mut text: Vec<char> = text.chars().collect();
        match change {
            0 => {
                let place = place.index(text.len() + 1);
                text.insert(place, new);
            }
            1 if !text.is_empty() => {
                let place = place.index(text.len());
                text[place] = new;
            }
            2 if !text.is_empty() => {
                let place = place.index(text.len());
                text.remove(place);
            }
            _ => {}
        }
        assert_one_spelling_for_each(&String::from_iter(text))?;
    }
}
