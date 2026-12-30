//! Each type of SCR-061, Part 2, member by member: what may be left out, what may be `null`, and that nothing
//! else is there. The tables are written from the text of SCR-061 and not from the types.

use inkfold_wire::{
    AliasGet, AliasGetAnswer, AliasObject, AliasPatch, AliasSet, AliasSetAnswer, DeviceGet,
    DeviceGetAnswer, DeviceObject, DevicePatch, DeviceRenewCert, DeviceRenewCertAnswer,
    DeviceRevoke, DeviceRevokeAnswer, DeviceSet, DeviceSetAnswer, Error, KeyHashes,
    KeyLookupAnswer, KeyLookupQuery, KeyPatch, KeySet, KeySetAnswer, PushCreate, PushGet,
    PushGetAnswer, PushObject, PushSet, PushSetAnswer, QuotaGet, QuotaGetAnswer, QuotaObject,
    Request, write,
};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::members::{AIK, MEK, OPENPGP, THREAD_HMAC};
use crate::support::read_as;

#[derive(Clone, Copy, PartialEq)]
pub enum May {
    /// Always there and never `null`.
    Neither,
    BeNull,
    BeLeftOut,
    /// The two differ: each comes back as it was.
    Both,
}
use May::{BeLeftOut, BeNull, Both, Neither};

/// Name, what it may, and a value in JSON.
pub type Member = (&'static str, May, &'static str);

fn object<'a>(members: impl IntoIterator<Item = (&'a str, &'a str)>) -> String {
    let members = members.into_iter();
    let written: Vec<_> = members
        .map(|(name, value)| format!(r#""{name}":{value}"#))
        .collect();
    format!("{{{}}}", written.join(","))
}

/// What is written after `text` was read, alone and as the arguments of a call: the same.
fn outcome<T: Serialize + DeserializeOwned>(text: &str) -> Result<String, Error> {
    let written = |value: Result<T, Error>| {
        let bytes = value.and_then(|value| write(&value))?;
        String::from_utf8(bytes).map_err(|_| Error::Unwritable)
    };
    let alone = written(read_as::<T>(text));
    if text.starts_with('{') {
        let request = format!(r#"{{"using":[],"methodCalls":[["a",{text},"b"]]}}"#);
        let stored = read_as::<Request>(request)
            .and_then(|mut request| request.method_calls.remove(0).1.into_type());
        assert_eq!(written(stored), alone, "{text}");
    }
    alone
}

fn assert_same<T: Serialize + DeserializeOwned>(text: &str) {
    assert_eq!(outcome::<T>(text).as_deref(), Ok(text));
}

pub fn assert_wrong<T: Serialize + DeserializeOwned>(text: &str) {
    assert_eq!(outcome::<T>(text), Err(Error::WrongShape), "{text}");
}

/// The members stand in the order in which they are written. A certificate has bytes of any length.
pub fn assert_members<T: Serialize + DeserializeOwned>(members: &[Member]) {
    assert_members_but::<T>(members, &["cert"]);
}

/// As [`assert_members`], but the members in `may_be_empty`, and no others, are not tried with `""`.
pub fn assert_members_but<T: Serialize + DeserializeOwned>(
    members: &[Member],
    may_be_empty: &[&str],
) {
    let full = object(members.iter().map(|(name, _, value)| (*name, *value)));
    assert_same::<T>(&full);
    let needed = members
        .iter()
        .filter(|(_, may, _)| matches!(may, Neither | BeNull));
    assert_same::<T>(&object(needed.map(|(name, _, value)| (*name, *value))));

    for (at, (name, may, value)) in members.iter().enumerate() {
        // The member as `new`, or left out.
        let with = |new: Option<&str>| {
            let all = members.iter().enumerate();
            let kept = all.filter_map(|(place, (name, _, old))| {
                let value = if place == at { new } else { Some(*old) };
                value.map(|value| (*name, value))
            });
            object(kept)
        };
        if matches!(may, BeLeftOut | Both) {
            assert_same::<T>(&with(None));
        } else {
            assert_wrong::<T>(&with(None));
        }
        if matches!(may, BeNull | Both) {
            assert_same::<T>(&with(Some("null")));
        } else {
            assert_wrong::<T>(&with(Some("null")));
        }
        for wrong in [r#""""#, "-1", "0.5", "[[]]", "[null]", r#"{"":0}"#] {
            if wrong != r#""""# || !may_be_empty.contains(name) {
                assert_wrong::<T>(&with(Some(wrong)));
            }
        }

        let more = |name: &str| format!(r#"{},"{name}":{value}}}"#, &full[..full.len() - 1]);
        // One with a reference, and one with a capital.
        assert_wrong::<T>(&more(&format!("#{name}")));
        assert_wrong::<T>(&more(&name.to_uppercase()));
        // The same member again, and with its first letter as an escape.
        let escaped = format!("\\u{:04x}{}", name.as_bytes()[0], &name[1..]);
        for again in [name, escaped.as_str()] {
            assert_eq!(outcome::<T>(&more(again)), Err(Error::DuplicateKey));
        }
    }

    let values: Vec<_> = members.iter().map(|(_, _, value)| *value).collect();
    let array = format!("[{}]", values.join(","));
    for wrong in [
        array.as_str(),
        "[]",
        "null",
        "true",
        r#""""#,
        r#"{"description":null}"#,
    ] {
        assert_wrong::<T>(wrong);
    }
}

/// A `/get` with the names of the members of its object, `others` among those that are none, and its answer.
fn assert_get<G, A>(ids: &'static str, members: &[Member], others: &[&str])
where
    G: Serialize + DeserializeOwned,
    A: Serialize + DeserializeOwned,
{
    let get = |properties: &str| {
        object([
            (ACCOUNT.0, ACCOUNT.2),
            ("ids", ids),
            ("properties", properties),
        ])
    };
    for (name, ..) in members {
        // Asking twice is no error.
        assert_same::<G>(&get(&format!(r#"["{name}","{name}"]"#)));
    }
    for name in ["", "ID", "description", "accountId"].iter().chain(others) {
        assert_wrong::<G>(&get(&format!(r#"["id","{name}"]"#)));
    }
    assert_wrong::<G>(&get(r#"[{"id":null}]"#));
    assert_members::<G>(&[
        ACCOUNT,
        ("ids", BeNull, ids),
        ("properties", Both, r#"["id"]"#),
    ]);
    // No type of Part 2 has a state.
    assert_members::<A>(&[ACCOUNT, ("list", Neither, "[]"), ("notFound", Neither, ids)]);
    let answer = |more| object([(ACCOUNT.0, ACCOUNT.2), more, ("list", "[]")]);
    assert_wrong::<A>(&answer(("state", r#""s1""#)));
}

/// None of these stands beside the arguments of the call, which are complete.
pub fn assert_no_more<T: Serialize + DeserializeOwned>(arguments: &[(&str, &str)], names: &[&str]) {
    assert_same::<T>(&object(arguments.iter().copied()));
    for name in names {
        for value in ["null", "{}", "[]"] {
            let more = arguments.iter().copied().chain([(*name, value)]);
            assert_wrong::<T>(&object(more));
        }
    }
}

const ACCOUNT: Member = (
    "accountId",
    Neither,
    r#""00010203-0405-0607-0809-0a0b0c0d0e0f""#,
);
const HASH: &str = r#""ieN0b0QleQQv2NkzttKr_kLpO5oWaR20jDz9oNO7g5g""#;
const DEVICE_ID: &str = r#""dddab0c5fe1ec70989d926c1d6e988d2""#;
const DEVICES: &str = r#"["dddab0c5fe1ec70989d926c1d6e988d2"]"#;
const DEVICE_DONE: &str = r#"{"dddab0c5fe1ec70989d926c1d6e988d2":null}"#;
const DEVICE_NOT: &str = r#"{"dddab0c5fe1ec70989d926c1d6e988d2":{"type":"notFound"}}"#;

/// 213 bytes.
const ARKS: &str = r#""AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA""#;

#[test]
fn a_quota() {
    let quota = [
        ("id", Neither, r#""singleton""#),
        ("used", BeLeftOut, "67109478"),
        ("hardLimit", BeLeftOut, "5368709120"),
    ];
    assert_members::<QuotaObject>(&quota);
    let others = ["hard_limit", "limit", "name", "scope"];
    assert_get::<QuotaGet, QuotaGetAnswer>(r#"["singleton","other"]"#, &quota, &others);
}

/// `Key/get` and its object, all nine members, are in `members.rs`.
#[test]
fn a_set_of_keys() {
    assert_members::<KeyPatch>(&[
        ("keyBundle", BeLeftOut, r#""AQID""#),
        ("signedDeviceList", BeLeftOut, r#""AQID""#),
        ("wrappedArks", BeLeftOut, ARKS),
        ("wrappedOpenpgp", BeLeftOut, OPENPGP),
        ("wrappedMek", BeLeftOut, MEK),
        ("wrappedThreadHmac", BeLeftOut, THREAD_HMAC),
        ("wrappedAik", BeLeftOut, AIK),
    ]);
    assert_wrong::<KeyPatch>(r#"{"submissionKey":"AQID"}"#);
    assert_wrong::<KeyPatch>(r#"{"id":"singleton"}"#);
    assert_members::<KeyHashes>(&[
        ("keyBundle", Both, HASH),
        ("signedDeviceList", Both, HASH),
        ("wrappedArks", Both, HASH),
        ("wrappedOpenpgp", Both, HASH),
        ("wrappedMek", Both, HASH),
        ("wrappedThreadHmac", Both, HASH),
        ("wrappedAik", Both, HASH),
    ]);
    assert_wrong::<KeyHashes>(r#"{"submissionKey":null}"#);
    assert_members::<KeySet>(&[
        ACCOUNT,
        ("ifUnchanged", Neither, r#"{"keyBundle":null}"#),
        ("update", Neither, r#"{"singleton":{"keyBundle":"AQID"}}"#),
    ]);
    assert_no_more::<KeySet>(
        &[
            (ACCOUNT.0, ACCOUNT.2),
            ("ifUnchanged", "{}"),
            ("update", "{}"),
        ],
        &["create", "destroy", "ifInState"],
    );
    assert_members::<KeySetAnswer>(&[
        ACCOUNT,
        ("updated", Neither, r#"{"singleton":null}"#),
        ("notUpdated", Neither, r#"{"other":{"type":"notFound"}}"#),
    ]);
}

#[test]
fn a_device() {
    let device = [
        ("id", Neither, DEVICE_ID),
        ("encName", Both, r#""AQID""#),
        ("created", BeLeftOut, "1778803200"),
        ("revoked", BeLeftOut, "false"),
        ("cert", Both, r#""MIIB""#),
    ];
    assert_members::<DeviceObject>(&device);
    let others = ["name", "pubkey", "pushHandle", "handle"];
    assert_get::<DeviceGet, DeviceGetAnswer>(DEVICES, &device, &others);

    assert_members::<DevicePatch>(&[("encName", Both, r#""BAUG""#)]);
    for (name, value) in [("revoked", "true"), ("cert", "null"), ("id", DEVICE_ID)] {
        assert_wrong::<DevicePatch>(&object([(name, value)]));
    }
    assert_members::<DeviceSet>(&[
        ACCOUNT,
        (
            "update",
            Neither,
            r#"{"dddab0c5fe1ec70989d926c1d6e988d2":{"encName":null}}"#,
        ),
    ]);
    assert_no_more::<DeviceSet>(
        &[(ACCOUNT.0, ACCOUNT.2), ("update", "{}")],
        &["create", "destroy", "ifInState"],
    );
    assert_members::<DeviceSetAnswer>(&[
        ACCOUNT,
        ("updated", Neither, DEVICE_DONE),
        ("notUpdated", Neither, DEVICE_NOT),
    ]);
}

#[test]
fn a_device_is_revoked_and_its_certificate_is_renewed() {
    assert_members::<DeviceRevoke>(&[ACCOUNT, ("ids", Neither, DEVICES)]);
    assert_members::<DeviceRevokeAnswer>(&[
        ACCOUNT,
        ("revoked", Neither, DEVICES),
        ("notRevoked", Neither, DEVICE_NOT),
    ]);
    assert_members::<DeviceRenewCert>(&[ACCOUNT]);
    assert_no_more::<DeviceRenewCert>(&[(ACCOUNT.0, ACCOUNT.2)], &["id", "ids", "csr"]);
    assert_members::<DeviceRenewCertAnswer>(&[ACCOUNT, ("cert", Neither, r#""MIIB""#)]);
}

#[test]
fn a_push_subscription() {
    let push = [("id", Neither, DEVICE_ID)];
    assert_members::<PushObject>(&push);
    assert_get::<PushGet, PushGetAnswer>(DEVICES, &push, &["handle", "url", "keys", "expires"]);

    assert_members::<PushCreate>(&[("handle", Neither, HASH)]);
    assert_members::<PushSet>(&[
        ACCOUNT,
        (
            "create",
            BeLeftOut,
            r#"{"k1":{"handle":"ieN0b0QleQQv2NkzttKr_kLpO5oWaR20jDz9oNO7g5g"}}"#,
        ),
        ("destroy", BeLeftOut, DEVICES),
    ]);
    assert_no_more::<PushSet>(&[(ACCOUNT.0, ACCOUNT.2)], &["update", "ifInState"]);
    assert_members::<PushSetAnswer>(&[
        ACCOUNT,
        (
            "created",
            Neither,
            r#"{"k1":{"id":"dddab0c5fe1ec70989d926c1d6e988d2"}}"#,
        ),
        ("notCreated", Neither, r#"{"k2":{"type":"forbidden"}}"#),
        ("destroyed", Neither, DEVICES),
        ("notDestroyed", Neither, DEVICE_NOT),
    ]);
}

/// Neither an object nor what a create gives back has a place for it.
#[test]
fn a_handle_is_in_no_answer() {
    let shown = object([("id", DEVICE_ID), ("handle", HASH)]);
    assert_wrong::<PushObject>(&shown);
    assert_wrong::<PushGetAnswer>(&object([
        (ACCOUNT.0, ACCOUNT.2),
        ("list", &format!("[{shown}]")),
        ("notFound", "[]"),
    ]));
    assert_wrong::<PushSetAnswer>(&object([
        (ACCOUNT.0, ACCOUNT.2),
        ("created", &format!(r#"{{"k1":{shown}}}"#)),
        ("notCreated", "{}"),
        ("destroyed", "[]"),
        ("notDestroyed", "{}"),
    ]));
}

#[test]
fn an_alias() {
    const IDS: &str = r#"["ieN0b0QleQQv2NkzttKr_kLpO5oWaR20jDz9oNO7g5g"]"#;
    let alias = [
        ("id", Neither, HASH),
        ("state", BeLeftOut, r#""active""#),
        ("encLabel", Both, r#""AQID""#),
    ];
    assert_members::<AliasObject>(&alias);
    let others = ["address", "label", "kind", "grant"];
    assert_get::<AliasGet, AliasGetAnswer>(IDS, &alias, &others);

    assert_members::<AliasPatch>(&[
        ("state", BeLeftOut, r#""killed""#),
        ("encLabel", Both, r#""AQID""#),
    ]);
    assert_wrong::<AliasPatch>(&object([("id", HASH)]));
    assert_members::<AliasSet>(&[
        ACCOUNT,
        (
            "update",
            Neither,
            r#"{"ieN0b0QleQQv2NkzttKr_kLpO5oWaR20jDz9oNO7g5g":{"state":"killed"}}"#,
        ),
    ]);
    assert_no_more::<AliasSet>(
        &[(ACCOUNT.0, ACCOUNT.2), ("update", "{}")],
        &["create", "destroy", "ifInState"],
    );
    assert_members::<AliasSetAnswer>(&[
        ACCOUNT,
        (
            "updated",
            Neither,
            r#"{"ieN0b0QleQQv2NkzttKr_kLpO5oWaR20jDz9oNO7g5g":null}"#,
        ),
        (
            "notUpdated",
            Neither,
            r#"{"ieN0b0QleQQv2NkzttKr_kLpO5oWaR20jDz9oNO7g5g":{"type":"notFound"}}"#,
        ),
    ]);
}

#[test]
fn a_key_lookup() {
    const ADDRESS: Member = ("address", Neither, r#""someone@example.org""#);
    assert_members::<KeyLookupQuery>(&[ACCOUNT, ADDRESS]);
    assert_no_more::<KeyLookupQuery>(
        &[(ACCOUNT.0, ACCOUNT.2), (ADDRESS.0, ADDRESS.2)],
        &["filter", "sort", "limit", "position", "ids"],
    );
    assert_members::<KeyLookupAnswer>(&[ACCOUNT, ADDRESS, ("keys", Neither, r#"["xsBN","xsBN"]"#)]);
}
