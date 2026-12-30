//! The values of the objects of SCR-061, Part 2: each closed list, each limit at both ends and one beyond, and
//! what has no `Debug` text.

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::marker::PhantomData;

use inkfold_wire::{
    AliasId, AliasObject, AliasPatch, AliasProperty, AliasState, DeviceObject, DevicePatch,
    DeviceProperty, DeviceRenewCertAnswer, DeviceRevoke, EncLabel, Error, FixedBytes, KeyBundle,
    KeyGetAnswer, KeyHashes, KeyLookupAnswer, KeyLookupQuery, KeyObject, KeyPatch, KeyProperty,
    KeySet, KeySetAnswer, Kill, LookupAddress, PushCreate, PushProperty, PushSet, QuotaObject,
    QuotaProperty, Request, SignedDeviceList, Updated, WrappedAik, WrappedArks, WrappedMek,
    WrappedOpenpgp, WrappedThreadHmac, write,
};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::support::{assert_error_hides, assert_refused, assert_same_text, read_as};

const ACCOUNT: &str = r#""accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f""#;

/// Which variant each name is stands in `object_limits.rs`.
fn assert_names<T: Serialize + DeserializeOwned>(names: &[&str]) {
    for name in names {
        assert_same_text::<T>(&format!(r#""{name}""#));
        // A derived enum would take the first one.
        assert_refused::<T>(&[
            &format!(r#"{{"{name}":null}}"#),
            &format!(r#""{}""#, name.to_uppercase()),
        ]);
    }
    assert_refused::<T>(&[r#""""#, "null", "0", "[]", "{}", r#""name""#]);
    assert_error_hides::<T>("MARKER");
}

#[test]
fn inv_7_a_closed_list_has_its_names_and_no_other() {
    assert_names::<QuotaProperty>(&["id", "used", "hardLimit"]);
    assert_names::<KeyProperty>(&[
        "id",
        "submissionKey",
        "keyBundle",
        "signedDeviceList",
        "wrappedArks",
        "wrappedOpenpgp",
        "wrappedMek",
        "wrappedThreadHmac",
        "wrappedAik",
    ]);
    assert_names::<DeviceProperty>(&["id", "encName", "created", "revoked", "cert"]);
    assert_names::<PushProperty>(&["id"]);
    assert_refused::<PushProperty>(&[r#""handle""#]);
    assert_names::<AliasProperty>(&["id", "state", "encLabel"]);
    assert_names::<AliasState>(&["active", "killed"]);
    assert_names::<Kill>(&["killed"]);
    assert_refused::<Kill>(&[r#""active""#]);
}

/// So many letters `A`, which are bytes of zero.
fn letters(count: usize) -> String {
    format!(r#""{}""#, "A".repeat(count))
}

/// The least and the most letters of base64url that are taken, and the next number of letters on each side that
/// is a whole number of bytes.
fn assert_lengths<T: Serialize + DeserializeOwned>(taken: [usize; 2], refused: [usize; 2]) {
    for count in taken {
        assert_same_text::<T>(&letters(count));
    }
    for count in refused {
        assert_refused::<T>(&[&letters(count)]);
    }
}

#[test]
fn bytes_keep_their_lengths() {
    // 1 byte is 2 letters, 16,384 bytes are 21,846 and 16,385 are 21,847.
    assert_lengths::<KeyBundle>([2, 21_846], [0, 21_847]);
    assert_lengths::<SignedDeviceList>([2, 21_846], [0, 21_847]);
    // 212 bytes are 283 letters, 213 are 284 and 214 are 286.
    assert_lengths::<WrappedArks>([284, 284], [283, 286]);
    // 96 bytes are 128 letters, 97 are 130, 65,632 are 87,510 and 65,633 are 87,511.
    assert_lengths::<WrappedOpenpgp>([130, 87_510], [128, 87_511]);
    // 125 bytes are 167 letters, 126 are 168 and 127 are 170.
    assert_lengths::<WrappedMek>([168, 168], [167, 170]);
    // 131 bytes are 175 letters, 132 are 176 and 133 are 178.
    assert_lengths::<WrappedThreadHmac>([176, 176], [175, 178]);
    // 123 bytes are 164 letters, 124 are 166 and 125 are 167.
    assert_lengths::<WrappedAik>([166, 166], [164, 167]);
    // 1,024 bytes are 1,366 letters and 1,025 are 1,367.
    assert_lengths::<EncLabel>([2, 1366], [0, 1367]);
    // 31 bytes are 42 letters, 32 are 43 and 33 are 44.
    assert_lengths::<AliasId>([43, 43], [42, 44]);
}

/// The members have the types whose lengths are tried above.
#[test]
fn members_keep_their_lengths() {
    fn assert_member<T: Serialize + DeserializeOwned>(
        (before, name): (&str, &str),
        taken: [usize; 2],
        refused: [usize; 2],
    ) {
        let object = |count| format!(r#"{{{before}"{name}":{}}}"#, letters(count));
        for count in taken {
            assert_same_text::<T>(&object(count));
        }
        for count in refused {
            assert_refused::<T>(&[&object(count)]);
        }
    }
    for name in ["keyBundle", "signedDeviceList"] {
        assert_member::<KeyPatch>(("", name), [2, 21_846], [0, 21_847]);
        let before = r#""id":"singleton","#;
        assert_member::<KeyObject>((before, name), [2, 21_846], [0, 21_847]);
    }
    assert_member::<KeyPatch>(("", "wrappedArks"), [284, 284], [283, 286]);
    let before = r#""id":"singleton","#;
    assert_member::<KeyObject>((before, "wrappedArks"), [284, 284], [283, 286]);
    for (name, taken, refused) in [
        ("wrappedOpenpgp", [130, 87_510], [128, 87_511]),
        ("wrappedMek", [168, 168], [167, 170]),
        ("wrappedThreadHmac", [176, 176], [175, 178]),
        ("wrappedAik", [166, 166], [164, 167]),
    ] {
        assert_member::<KeyPatch>(("", name), taken, refused);
        assert_member::<KeyObject>((before, name), taken, refused);
    }
    for name in KEYS {
        assert_member::<KeyHashes>(("", name), [43, 43], [42, 44]);
    }
    assert_member::<PushCreate>(("", "handle"), [43, 43], [42, 44]);
    assert_member::<DevicePatch>(("", "encName"), [2, 1366], [0, 1367]);
    let before = r#""id":"dddab0c5fe1ec70989d926c1d6e988d2","#;
    assert_member::<DeviceObject>((before, "encName"), [2, 1366], [0, 1367]);
    assert_member::<AliasPatch>(("", "encLabel"), [2, 1366], [0, 1367]);
    let before = format!(r#""id":{},"#, letters(43));
    assert_member::<AliasObject>((&before, "encLabel"), [2, 1366], [0, 1367]);
}

#[test]
fn numbers_keep_their_limits() {
    let quota = |name: &str, n: &str| format!(r#"{{"id":"singleton","{name}":{n}}}"#);
    let device = |n: &str| format!(r#"{{"id":"dddab0c5fe1ec70989d926c1d6e988d2","created":{n}}}"#);
    for n in ["0", "9007199254740991"] {
        assert_same_text::<QuotaObject>(&quota("used", n));
        assert_same_text::<QuotaObject>(&quota("hardLimit", n));
        assert_same_text::<DeviceObject>(&device(n));
    }
    for n in ["-1", "9007199254740992", "1.0"] {
        assert_refused::<QuotaObject>(&[&quota("used", n), &quota("hardLimit", n)]);
        assert_refused::<DeviceObject>(&[&device(n)]);
    }
}

#[test]
fn one_call_revokes_1_to_16_devices() {
    let revoke = |count: usize| {
        let ids: Vec<_> = (0..count).map(|n| format!(r#""{n:032x}""#)).collect();
        format!(r#"{{{ACCOUNT},"ids":[{}]}}"#, ids.join(","))
    };
    for count in [1, 16] {
        assert_same_text::<DeviceRevoke>(&revoke(count));
    }
    assert_refused::<DeviceRevoke>(&[&revoke(0), &revoke(17)]);
}

#[test]
fn one_call_makes_at_most_one_subscription() {
    let set = |count: usize| {
        let handle = letters(43);
        let entries: Vec<_> = (0..count)
            .map(|n| format!(r#""k{n}":{{"handle":{handle}}}"#))
            .collect();
        format!(r#"{{{ACCOUNT},"create":{{{}}}}}"#, entries.join(","))
    };
    for count in [0, 1] {
        assert_same_text::<PushSet>(&set(count));
    }
    assert_refused::<PushSet>(&[&set(2)]);
}

#[test]
fn one_call_changes_the_keys_at_most_once() {
    let set = |update: &str| format!(r#"{{{ACCOUNT},"ifUnchanged":{{}},"update":{update}}}"#);
    // Another id is read, so that it is answered `notFound`.
    for update in ["{}", r#"{"singleton":{}}"#, r#"{"other":{}}"#] {
        assert_same_text::<KeySet>(&set(update));
    }
    assert_refused::<KeySet>(&[
        &set(r#"{"singleton":{},"other":{}}"#),
        &set(r#"{"":{}}"#),
        &set(r#"{"a b":{}}"#),
        &set(r##"{"#k1":{}}"##),
        &set(r#"{"singleton":null}"#),
    ]);
    let answer = |updated: &str| format!(r#"{{{ACCOUNT},"updated":{updated},"notUpdated":{{}}}}"#);
    assert_same_text::<KeySetAnswer>(&answer("{}"));
    assert_refused::<KeySetAnswer>(&[&answer(r#"{"other":null}"#)]);
}

/// What a patch of `Key/set` can name, in the order in which it is written.
const KEYS: [&str; 7] = [
    "keyBundle",
    "signedDeviceList",
    "wrappedArks",
    "wrappedOpenpgp",
    "wrappedMek",
    "wrappedThreadHmac",
    "wrappedAik",
];

/// Every choice of the seven members in `ifUnchanged` against every choice in the patch: read if they are the
/// same, and else refused.
#[test]
fn a_set_of_keys_names_exactly_what_it_replaces() {
    let members = |value: [&str; 7], choice: usize| {
        let chosen = (0..7).filter(|place| choice >> place & 1 == 1);
        let written: Vec<_> = chosen
            .map(|place| format!(r#""{}":{}"#, KEYS[place], value[place]))
            .collect();
        format!("{{{}}}", written.join(","))
    };
    let assert_read = |hashes: &str, update: &str, taken: bool| {
        let text = format!(r#"{{{ACCOUNT},"ifUnchanged":{hashes},"update":{update}}}"#);
        if taken {
            assert_same_text::<KeySet>(&text);
        } else {
            assert_refused::<KeySet>(&[&text]);
        }
    };
    let hash = letters(43);
    let values = [2, 2, 284, 130, 168, 176, 166].map(letters);
    let values = values.each_ref().map(String::as_str);
    for named in 0..128 {
        // `null` says that there was nothing, and names the member all the same.
        for hashes in [["null"; 7], [hash.as_str(); 7]] {
            let hashes = members(hashes, named);
            for patched in 0..128 {
                let patch = members(values, patched);
                for id in ["singleton", "other"] {
                    let update = format!(r#"{{"{id}":{patch}}}"#);
                    assert_read(&hashes, &update, named == patched);
                }
            }
            assert_read(&hashes, "{}", named == 0);
        }
    }
}

/// A handler that compares the hashes it was given would find none here, and overwrite. As the arguments of a
/// call it is refused too, which is `invalidArguments`.
#[test]
fn a_set_of_keys_without_a_hash_for_its_patch_is_refused() {
    let set = |hashes: &str| {
        format!(
            r#"{{{ACCOUNT},"ifUnchanged":{hashes},"update":{{"singleton":{{"keyBundle":"AQID"}}}}}}"#
        )
    };
    let as_arguments = |text: &str| {
        let request = format!(r#"{{"using":[],"methodCalls":[["Key/set",{text},"c0"]]}}"#);
        let mut request = read_as::<Request>(request)?;
        request
            .method_calls
            .remove(0)
            .1
            .into_type::<KeySet>()
            .map(|_| ())
    };
    assert_refused::<KeySet>(&[&set("{}")]);
    assert_eq!(as_arguments(&set("{}")), Err(Error::WrongShape));
    assert_eq!(as_arguments(&set(r#"{"keyBundle":null}"#)), Ok(()));
}

/// SCR-061 gives no length for one.
#[test]
fn a_certificate_may_be_empty() {
    assert_same_text::<DeviceObject>(r#"{"id":"dddab0c5fe1ec70989d926c1d6e988d2","cert":""}"#);
    assert_same_text::<DeviceRenewCertAnswer>(&format!(r#"{{{ACCOUNT},"cert":""}}"#));
    let answer = format!(r#"{{{ACCOUNT},"address":"a@b","keys":["","xsBN"]}}"#);
    assert_same_text::<KeyLookupAnswer>(&answer);
}

#[test]
fn an_alias_can_only_be_killed() {
    assert_same_text::<AliasPatch>(r#"{"state":"killed","encLabel":null}"#);
    assert_refused::<AliasPatch>(&[
        r#"{"state":"active"}"#,
        r#"{"state":null}"#,
        r#"{"state":true}"#,
    ]);
}

/// 0xF8 is written with `-` and 0x00 with `A`. As texts, `-` comes first.
#[test]
fn a_map_is_written_by_the_bytes_of_its_ids() {
    let map = BTreeMap::from([
        (FixedBytes([0xF8; 3]), Updated::AsAsked),
        (FixedBytes([0; 3]), Updated::AsAsked),
    ]);
    assert_eq!(write(&map).unwrap(), br#"{"AAAA":null,"-Pj4":null}"#);
}

/// They hold a push handle, a wrapped key or an address. Of the two constants the one in the `impl` for the type wins,
/// where its bound holds.
#[test]
fn inv_7_what_holds_a_handle_a_wrapped_key_or_an_address_has_no_debug_text() {
    struct Shown<T>(PhantomData<T>);
    impl<T: Debug> Shown<T> {
        const DEBUG: bool = true;
    }
    trait Otherwise {
        const DEBUG: bool = false;
    }
    impl<T> Otherwise for Shown<T> {}

    assert_eq!(
        [Shown::<PushCreate>::DEBUG, Shown::<PushSet>::DEBUG],
        [false; 2]
    );
    let keys = [
        Shown::<KeyObject>::DEBUG,
        Shown::<KeyGetAnswer>::DEBUG,
        Shown::<KeyPatch>::DEBUG,
        Shown::<KeySet>::DEBUG,
    ];
    assert_eq!(keys, [false; 4]);
    let lookup = [
        Shown::<LookupAddress>::DEBUG,
        Shown::<KeyLookupQuery>::DEBUG,
        Shown::<KeyLookupAnswer>::DEBUG,
    ];
    assert_eq!(lookup, [false; 3]);
    // The search itself works, and the bytes alone show their type only.
    assert_eq!([Shown::<KeyHashes>::DEBUG], [true]);
    assert_eq!(format!("{:?}", FixedBytes([1; 32])), "FixedBytes");
}

/// The texts of `serde`, which [`inkfold_wire::read`] never shows.
#[test]
fn inv_7_an_error_quotes_no_handle_no_key_and_no_address() {
    let quotes = |error: Option<serde_json::Error>| {
        error.is_none_or(|error| format!("{error} {error:?}").contains("MARKER"))
    };
    let create = serde_json::from_str::<PushCreate>(r#"{"handle":"MARKER"}"#);
    assert!(!quotes(create.err()));
    let patch = serde_json::from_str::<KeyPatch>(r#"{"wrappedArks":"MARKER"}"#);
    assert!(!quotes(patch.err()));
    let address = "MARKER".repeat(43);
    let address = serde_json::from_str::<LookupAddress>(&format!("\"{address}\""));
    assert!(!quotes(address.err()));
}

/// The limit counts bytes: `é` has two. The text comes back as it was, with its spaces and capitals.
#[test]
fn an_address_keeps_its_lengths() {
    let address = |text: &str| format!(r#""{text}""#);
    for text in [
        "a@b",
        " a@B ",
        "\u{e9}a",
        &"a".repeat(254),
        &"\u{e9}".repeat(127),
    ] {
        assert_same_text::<LookupAddress>(&address(text));
        let made = LookupAddress::try_from(text.to_owned());
        assert_eq!(made.as_ref().map(LookupAddress::get), Ok(text));
    }
    for text in [
        "",
        "ab",
        "\u{e9}",
        &"a".repeat(255),
        &format!("{}a", "\u{e9}".repeat(127)),
    ] {
        assert_refused::<LookupAddress>(&[&address(text)]);
        let refused = LookupAddress::try_from(text.to_owned()).err();
        assert_eq!(refused, Some(Error::WrongShape));
    }
}

#[test]
fn a_lookup_gives_0_to_8_certificates() {
    let answer = |count: usize| {
        let keys = vec![r#""xsBN""#; count].join(",");
        format!(r#"{{{ACCOUNT},"address":"a@b","keys":[{keys}]}}"#)
    };
    for count in [0, 8] {
        assert_same_text::<KeyLookupAnswer>(&answer(count));
    }
    assert_refused::<KeyLookupAnswer>(&[&answer(9)]);
}
