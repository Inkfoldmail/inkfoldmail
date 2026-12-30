//! Each type of SCR-061, Part 1, member by member: what may be left out, what may be `null`, and that nothing
//! else is there. The tables are written from the text of SCR-061 and not from the types.

use inkfold_wire::{
    EmailFilter, EmailGet, EmailGetAnswer, EmailObject, EmailPatch, EmailQuery, EmailQueryAnswer,
    EmailSet, EmailSetAnswer, EmailSort, Error, KeyGet, KeyGetAnswer, KeyObject, MailboxCreate,
    MailboxGet, MailboxGetAnswer, MailboxObject, MailboxPatch, MailboxSet, MailboxSetAnswer,
    Request, SubmissionCreate, SubmissionGet, SubmissionGetAnswer, SubmissionObject,
    SubmissionPatch, SubmissionSet, SubmissionSetAnswer, ThreadGet, ThreadGetAnswer, ThreadObject,
    write,
};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::support::read_as;

#[derive(Clone, Copy, PartialEq)]
enum May {
    /// Always there and never `null`.
    Neither,
    BeNull,
    BeLeftOut,
    /// The two differ: each comes back as it was.
    Both,
}
use May::{BeLeftOut, BeNull, Both, Neither};

/// Name, what it may, and a value in JSON.
type Member = (&'static str, May, &'static str);

fn object<'a>(members: impl IntoIterator<Item = (&'a str, &'a str)>) -> String {
    let members = members.into_iter();
    let written: Vec<_> = members
        .map(|(name, value)| format!(r#""{name}":{value}"#))
        .collect();
    format!("{{{}}}", written.join(","))
}

/// What is written after `text` was read. As the arguments of a call it gives the same.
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

fn assert_wrong<T: Serialize + DeserializeOwned>(text: &str) {
    assert_eq!(outcome::<T>(text), Err(Error::WrongShape), "{text}");
}

/// The members stand in the order in which they are written.
fn assert_members<T: Serialize + DeserializeOwned>(members: &[Member]) {
    let all = || members.iter().map(|(name, _, value)| (*name, *value));
    let full = object(all());
    assert_same::<T>(&full);

    let needed = members
        .iter()
        .filter(|(_, may, _)| matches!(may, Neither | BeNull));
    let least = object(needed.map(|(name, _, value)| (*name, *value)));
    assert_same::<T>(&least);

    for (at, (name, may, value)) in members.iter().enumerate() {
        let without = object(all().filter(|(other, _)| other != name));
        if matches!(may, BeLeftOut | Both) {
            assert_same::<T>(&without);
        } else {
            assert_wrong::<T>(&without);
        }

        let with =
            |new| object(all().map(|(other, old)| (other, if other == *name { new } else { old })));
        if matches!(may, BeNull | Both) {
            assert_same::<T>(&with("null"));
        } else {
            assert_wrong::<T>(&with("null"));
        }
        // No member is a number and a list, or the other way round, and none is a text that is empty.
        for wrong in [r#""""#, "-1", "0.5", "[[]]", "[null]", r#"{"":0}"#] {
            assert_wrong::<T>(&with(wrong));
        }

        // Another member in front of this one, and one with a reference.
        let other = all().take(at).chain([("description", "null")]);
        assert_wrong::<T>(&object(other.chain(all().skip(at))));
        let more = |name: &str, value| {
            let open = &full[..full.len() - 1];
            format!(r#"{open},"{name}":{value}}}"#)
        };
        assert_wrong::<T>(&more(&format!("#{name}"), "null"));

        // The same member again, and with its first letter as an escape.
        let escaped = format!("\\u{:04x}{}", name.as_bytes()[0], &name[1..]);
        for again in [name, escaped.as_str()] {
            let twice = more(again, value);
            assert_eq!(outcome::<T>(&twice), Err(Error::DuplicateKey), "{twice}");
        }
    }

    let values: Vec<_> = members.iter().map(|(_, _, value)| *value).collect();
    for wrong in [
        &format!("[{}]", values.join(",")),
        "[]",
        "null",
        "true",
        r#""""#,
    ] {
        assert_wrong::<T>(wrong);
    }
}

const ACCOUNT: Member = (
    "accountId",
    Neither,
    r#""00010203-0405-0607-0809-0a0b0c0d0e0f""#,
);
const HASH: &str = r#""aHubLHClxmXOsn-yl2Hu2RaIZQhROP1uEsEzYtcR_0E""#;
const BLOB: &str = r#""b9f00102030405060708090a0b0c0d0e""#;
const SUBMISSION: &str = r#""d24d31ffb4ef5d15fba115260bc3c0e0""#;
const ROUTING: &str = r#""AQABAgMEBQYHCAkKCwwNDg8AAAeKIALi_LSZE8oCrTOf_QyyEpri""#;
const EDGE_SIG: &str =
    r#""GlvssnGiaIQ0aPMrDr4u7pSm_qbwuIMuHQPHhFThF2JVwpLO9kuyzHNljQobdxlQbm98BvsaAmYQE7yy-eWp9A""#;

const MAILBOX: [Member; 5] = [
    ("id", Neither, r#""m3""#),
    ("role", Both, r#""sent""#),
    ("encName", BeLeftOut, r#""AQID""#),
    ("parentId", Both, r#""m1""#),
    ("sort", BeLeftOut, "7"),
];
const EMAIL: [Member; 12] = [
    ("id", Neither, r#""e7Q""#),
    ("blobId", BeLeftOut, BLOB),
    ("pkesk", BeLeftOut, r#""wcFM""#),
    ("envelope", BeLeftOut, r#""VkUB""#),
    ("routing", BeLeftOut, ROUTING),
    ("edgeSig", BeLeftOut, EDGE_SIG),
    ("sealEpoch", BeLeftOut, "1"),
    ("mailboxIds", BeLeftOut, r#"{"m1":true}"#),
    ("keywords", BeLeftOut, r#"{"$seen":true}"#),
    ("receivedHour", BeLeftOut, "494112"),
    ("sizeBucket", BeLeftOut, "2"),
    ("threadHint", Both, HASH),
];
const THREAD: [Member; 2] = [
    ("id", Neither, HASH),
    ("emailIds", BeLeftOut, r#"["e7Q","e7S"]"#),
];
const OF_SUBMISSION: [Member; 6] = [
    ("id", Neither, SUBMISSION),
    ("recipientCount", BeLeftOut, "2"),
    ("holdUntil", Both, "1778803210"),
    ("state", BeLeftOut, r#""failed""#),
    ("failure", Both, r#""refused""#),
    ("updated", BeLeftOut, "1778803200"),
];
/// 213 bytes.
const ARKS: &str = r#""AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA""#;
/// 97 bytes.
pub const OPENPGP: &str = r#""AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA""#;
/// 126 bytes.
pub const MEK: &str = r#""AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA""#;
/// 132 bytes.
pub const THREAD_HMAC: &str = r#""AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA""#;
/// 124 bytes.
pub const AIK: &str = r#""AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA""#;
const KEY: [Member; 9] = [
    ("id", Neither, r#""singleton""#),
    ("submissionKey", Both, r#""AQID""#),
    ("keyBundle", Both, r#""AQID""#),
    ("signedDeviceList", Both, r#""AQID""#),
    ("wrappedArks", Both, ARKS),
    ("wrappedOpenpgp", BeLeftOut, OPENPGP),
    ("wrappedMek", BeLeftOut, MEK),
    ("wrappedThreadHmac", BeLeftOut, THREAD_HMAC),
    ("wrappedAik", BeLeftOut, AIK),
];

#[test]
fn an_object_has_the_members_that_were_asked_for_and_its_id() {
    assert_members::<MailboxObject>(&MAILBOX);
    assert_members::<ThreadObject>(&THREAD);
    assert_members::<SubmissionObject>(&OF_SUBMISSION);
    assert_members::<KeyObject>(&KEY);
}

/// `""` is no wrong value for bytes of any length, so those two are looked at by themselves.
#[test]
fn a_message_has_the_members_that_were_asked_for_and_its_id() {
    let others: Vec<_> = EMAIL
        .into_iter()
        .filter(|(name, ..)| !matches!(*name, "pkesk" | "envelope"))
        .collect();
    assert_members::<EmailObject>(&others);
    let all = || EMAIL.iter().map(|(name, _, value)| (*name, *value));
    assert_same::<EmailObject>(&object(all()));
    for name in ["pkesk", "envelope"] {
        assert_same::<EmailObject>(&object(all().filter(|(other, _)| *other != name)));
        for wrong in ["null", "1", "[]", r#""A""#] {
            let with = all().map(|(other, old)| (other, if other == name { wrong } else { old }));
            assert_wrong::<EmailObject>(&object(with));
        }
    }
}

/// The names of the properties are those of the members, and there is no other.
#[test]
fn a_get_asks_for_the_members_of_its_object() {
    fn assert_get<T: Serialize + DeserializeOwned>(
        (ids, may): (&'static str, May),
        members: &[Member],
        others: &[&str],
    ) {
        let get = |properties: &str| {
            let list = [
                (ACCOUNT.0, ACCOUNT.2),
                ("ids", ids),
                ("properties", properties),
            ];
            object(list)
        };
        let names: Vec<_> = members
            .iter()
            .map(|(name, ..)| format!(r#""{name}""#))
            .collect();
        assert_same::<T>(&get(&format!("[{}]", names.join(","))));
        for name in names {
            // Asking twice is no error.
            assert_same::<T>(&get(&format!("[{name},{name}]")));
        }
        let common = ["", "ID", "description", "accountId"];
        for name in common.iter().chain(others) {
            assert_wrong::<T>(&get(&format!(r#"["id","{name}"]"#)));
        }
        assert_wrong::<T>(&get(r#"[{"id":null}]"#));
        assert_members::<T>(&[
            ACCOUNT,
            ("ids", may, ids),
            ("properties", Both, r#"["id"]"#),
        ]);
    }
    assert_get::<MailboxGet>((r#"["m1","m2"]"#, BeNull), &MAILBOX, &["name", "sortOrder"]);
    assert_get::<EmailGet>((r#"["e7Q","e9"]"#, Neither), &EMAIL, &["subject", "seipd"]);
    assert_get::<ThreadGet>(
        (
            r#"["ieN0b0QleQQv2NkzttKr_kLpO5oWaR20jDz9oNO7g5g"]"#,
            Neither,
        ),
        &THREAD,
        &["threadHint"],
    );
    assert_get::<SubmissionGet>(
        (r#"["d24d31ffb4ef5d15fba115260bc3c0e0"]"#, BeNull),
        &OF_SUBMISSION,
        &["blobId", "keyId"],
    );
    assert_get::<KeyGet>((r#"["singleton","m1"]"#, BeNull), &KEY, &["KeyBundle"]);
}

#[test]
fn an_answer_to_a_get_has_a_state_only_for_mailboxes_and_messages() {
    const STATE: Member = ("state", Neither, r#""s2""#);
    assert_members::<MailboxGetAnswer>(&[
        ACCOUNT,
        STATE,
        ("list", Neither, r#"[{"id":"m1"}]"#),
        ("notFound", Neither, r#"["m2"]"#),
    ]);
    assert_members::<EmailGetAnswer>(&[
        ACCOUNT,
        STATE,
        ("list", Neither, r#"[{"id":"e7Q"}]"#),
        ("notFound", Neither, r#"["e9"]"#),
    ]);
    assert_members::<ThreadGetAnswer>(&[
        ACCOUNT,
        ("list", Neither, "[]"),
        ("notFound", Neither, "[]"),
    ]);
    assert_members::<SubmissionGetAnswer>(&[
        ACCOUNT,
        ("list", Neither, "[]"),
        (
            "notFound",
            Neither,
            r#"["d24d31ffb4ef5d15fba115260bc3c0e0"]"#,
        ),
    ]);
    assert_members::<KeyGetAnswer>(&[
        ACCOUNT,
        ("list", Neither, r#"[{"id":"singleton"}]"#),
        ("notFound", Neither, r#"["m1"]"#),
    ]);
}

const STATES: [Member; 2] = [
    ("oldState", Neither, r#""s2""#),
    ("newState", Neither, r#""s4""#),
];

#[test]
fn a_set_of_mailboxes() {
    assert_members::<MailboxSet>(&[
        ACCOUNT,
        ("ifInState", Both, r#""s2""#),
        ("create", BeLeftOut, r#"{"k1":{"encName":"BwgJ"}}"#),
        ("update", BeLeftOut, r#"{"m2":{}}"#),
        ("destroy", BeLeftOut, r#"["m1","m1"]"#),
    ]);
    assert_members::<MailboxCreate>(&[
        ("role", Both, r#""sent""#),
        ("encName", Neither, r#""BwgJ""#),
        ("parentId", Both, r#""m1""#),
        ("sort", BeLeftOut, "2"),
    ]);
    assert_members::<MailboxPatch>(&[
        ("encName", BeLeftOut, r#""BwgJ""#),
        ("parentId", Both, r#""m1""#),
        ("sort", BeLeftOut, "9"),
    ]);
    for (name, value) in [("role", r#""sent""#), ("role", "null"), ("id", r#""m1""#)] {
        assert_wrong::<MailboxPatch>(&object([(name, value)]));
    }
    assert_members::<MailboxSetAnswer>(&[
        ACCOUNT,
        STATES[0],
        STATES[1],
        ("created", Neither, r#"{"k1":{"id":"m3","parentId":null}}"#),
        ("notCreated", Neither, r#"{"k2":{"type":"overQuota"}}"#),
        ("updated", Neither, r#"{"m2":null}"#),
        ("notUpdated", Neither, r#"{"m3":{"type":"notFound"}}"#),
        ("destroyed", Neither, r#"["m4"]"#),
        ("notDestroyed", Neither, r#"{"m1":{"type":"forbidden"}}"#),
    ]);
}

#[test]
fn a_set_of_messages() {
    assert_members::<EmailSet>(&[
        ACCOUNT,
        ("ifInState", Both, r#""s2""#),
        ("update", BeLeftOut, r#"{"e7Q":{"threadHint":null}}"#),
        ("destroy", BeLeftOut, r#"["e8","e9"]"#),
    ]);
    assert_wrong::<EmailSet>(&object([(ACCOUNT.0, ACCOUNT.2), ("create", "{}")]));
    assert_members::<EmailSetAnswer>(&[
        ACCOUNT,
        STATES[0],
        STATES[1],
        ("updated", Neither, r#"{"e7Q":null}"#),
        ("notUpdated", Neither, r#"{"e8":{"type":"willDestroy"}}"#),
        ("destroyed", Neither, r#"["e1"]"#),
        ("notDestroyed", Neither, r#"{"e8":{"type":"forbidden"}}"#),
    ]);
}

#[test]
fn a_patch_of_a_message_names_one_entry_or_the_thread() {
    assert_members::<EmailPatch>(&[
        ("keywords/$seen", Both, "true"),
        ("keywords/$flagged", Both, "true"),
        ("keywords/$answered", Both, "true"),
        ("keywords/$forwarded", Both, "true"),
        ("keywords/$draft", Both, "true"),
        ("mailboxIds/m1", Both, "true"),
        ("mailboxIds/m7VVVVVVVVVVVV", Both, "true"),
        ("threadHint", Both, HASH),
    ]);
}

#[test]
fn a_query_of_messages() {
    assert_members::<EmailQuery>(&[
        ACCOUNT,
        ("filter", Both, "{}"),
        (
            "sort",
            Both,
            r#"[{"property":"receivedHour","isAscending":true}]"#,
        ),
        ("position", BeLeftOut, "0"),
        ("limit", Both, "257"),
        ("calculateTotal", BeLeftOut, "false"),
    ]);
    assert_members::<EmailFilter>(&[
        ("inMailbox", BeLeftOut, r#""m1""#),
        ("hasKeyword", BeLeftOut, r#""$flagged""#),
        ("notKeyword", BeLeftOut, r#""$seen""#),
        ("afterHour", BeLeftOut, "494112"),
        ("beforeHour", BeLeftOut, "494113"),
    ]);
    assert_members::<EmailSort>(&[
        ("property", Neither, r#""receivedHour""#),
        ("isAscending", Neither, "false"),
    ]);
    assert_members::<EmailQueryAnswer>(&[
        ACCOUNT,
        ("queryState", Neither, r#""s4K2""#),
        ("canCalculateChanges", Neither, "false"),
        ("position", Neither, "0"),
        ("ids", Neither, r#"["e7Q"]"#),
        ("total", BeLeftOut, "17"),
        ("limit", BeLeftOut, "256"),
    ]);
}

#[test]
fn a_set_of_submissions() {
    assert_members::<SubmissionSet>(&[
        ACCOUNT,
        ("create", BeLeftOut, "{}"),
        (
            "update",
            BeLeftOut,
            r#"{"d24d31ffb4ef5d15fba115260bc3c0e0":{"state":"canceled"}}"#,
        ),
    ]);
    for (name, value) in [("destroy", "[]"), ("ifInState", "null")] {
        assert_wrong::<SubmissionSet>(&object([(ACCOUNT.0, ACCOUNT.2), (name, value)]));
    }
    assert_members::<SubmissionCreate>(&[
        ("id", Neither, SUBMISSION),
        ("blobId", Neither, BLOB),
        ("keyId", Neither, HASH),
        ("recipientCount", Neither, "2"),
        ("holdUntil", Both, "1778803210"),
    ]);
    assert_members::<SubmissionPatch>(&[("state", Neither, r#""canceled""#)]);
    assert_members::<SubmissionSetAnswer>(&[
        ACCOUNT,
        (
            "created",
            Neither,
            r#"{"k1":{"id":"d24d31ffb4ef5d15fba115260bc3c0e0","state":"queued"}}"#,
        ),
        ("notCreated", Neither, r#"{"k2":{"type":"blobNotFound"}}"#),
        (
            "updated",
            Neither,
            r#"{"d24d31ffb4ef5d15fba115260bc3c0e0":null}"#,
        ),
        (
            "notUpdated",
            Neither,
            r#"{"d24d31ffb4ef5d15fba115260bc3c0e0":{"type":"cannotUnsend"}}"#,
        ),
    ]);
}
