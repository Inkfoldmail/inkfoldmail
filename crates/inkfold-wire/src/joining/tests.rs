//! The members and lengths are written from the text of SCR-070, SCR-071 and SCR-101, and not from the types.

use std::collections::BTreeMap;

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::{
    AccountId, AccountRole, Budget, CreationId, EnrolAccount, Error, FixedBytes, InviteCreate,
    InviteCreated, InviteSet, InviteSetAnswer, LinkApprove, LinkApproved, LinkCollected,
    LinkCreate, LinkCreateAnswer, LinkDevice, LinkPending, LinkPendingAnswer, LinkReveal,
    RecoveryDevice, RecoveryHashes, RecoveryWrapAnswer, RegistrationStart, RegistrationStartAnswer,
    read, write,
};

mod texts;

const AMPLE: Budget = Budget {
    bytes: 1 << 20,
    items: 1 << 10,
    depth: 16,
};

/// What is written after `text` was read.
fn outcome<T: Serialize + DeserializeOwned>(text: &str) -> Result<String, Error> {
    let value: T = read(text.as_bytes(), &mut AMPLE.clone())?;
    String::from_utf8(write(&value)?).map_err(|_| Error::Unwritable)
}

fn assert_same<T: Serialize + DeserializeOwned>(text: &str) {
    assert_eq!(outcome::<T>(text).as_deref(), Ok(text));
}

fn assert_wrong<T: Serialize + DeserializeOwned>(text: &str) {
    assert_eq!(outcome::<T>(text), Err(Error::WrongShape), "{text}");
}

/// So many bytes of zero, as a member of JSON.
fn zeros(bytes: u32) -> String {
    let letters = (0..(bytes * 4).div_ceil(3)).map(|_| 'A');
    format!("\"{}\"", letters.collect::<String>())
}

enum Is {
    /// Exactly so many bytes.
    Bytes(u32),
    /// From so many bytes to so many.
    Between(u32, u32),
    /// A value, and some that are refused.
    Json(&'static str, &'static [&'static str]),
}
use Is::{Between, Bytes, Json};

const DEVICE: Is = Json(
    r#""303132333435363738393a3b3c3d3e3f""#,
    &[
        r#""303132333435363738393A3B3C3D3E3F""#,
        r#""303132333435363738393a3b3c3d3e""#,
        r#""MDEyMzQ1Njc4OTo7PD0-Pw""#,
    ],
);
const TIME: Is = Json("1798502400", &["-1", "1.5", "9007199254740992", r#""1""#]);
const LIST: Is = Between(1, 16_384);

fn object(members: &[(&str, String)]) -> String {
    let members = members.iter();
    let written = members.map(|(name, value)| format!(r#""{name}":{value}"#));
    format!("{{{}}}", written.collect::<Vec<_>>().join(","))
}

/// `members` is all that `T` has, in the order in which it is written, and each of them is required.
fn assert_members<T: Serialize + DeserializeOwned>(members: &[(&'static str, Is)]) {
    let full: Vec<_> = members
        .iter()
        .map(|(name, is)| {
            let value = match is {
                Bytes(count) | Between(count, _) => zeros(*count),
                Json(value, _) => (*value).to_owned(),
            };
            (*name, value)
        })
        .collect();
    let text = object(&full);
    assert_same::<T>(&text);
    // Another order is read, and written in this one.
    let turned: Vec<_> = full.iter().rev().cloned().collect();
    assert_eq!(outcome::<T>(&object(&turned)).as_ref(), Ok(&text));

    for (at, (name, is)) in members.iter().enumerate() {
        let with = |value: &str| {
            let mut changed = full.clone();
            value.clone_into(&mut changed[at].1);
            object(&changed)
        };
        let mut without = full.clone();
        without.remove(at);
        assert_wrong::<T>(&object(&without));
        for wrong in ["true", "[[]]", "[null]", r#"{"":0}"#] {
            assert_wrong::<T>(&with(wrong));
        }
        // A login is any text.
        if *name != "login" {
            assert_wrong::<T>(&with(r#""=""#));
        }
        let mut twice = full.clone();
        twice.push(full[at].clone());
        assert_eq!(outcome::<T>(&object(&twice)), Err(Error::DuplicateKey));
        let mut capital = full.clone();
        let other = name.to_uppercase();
        capital.push((&other, full[at].1.clone()));
        if other != *name {
            assert_wrong::<T>(&object(&capital));
        }
        match is {
            Json(_, refused) => {
                for wrong in *refused {
                    assert_wrong::<T>(&with(wrong));
                }
            }
            Bytes(least) | Between(least, _) => {
                let most = if let Between(_, most) = is {
                    most
                } else {
                    least
                };
                assert_same::<T>(&with(&zeros(*most)));
                for wrong in [least - 1, most + 1] {
                    assert_wrong::<T>(&with(&zeros(wrong)));
                }
                // The same bytes with padding, and in the other alphabet.
                let padded = zeros(*least).replace("A\"", "A=\"");
                assert_wrong::<T>(&with(&padded));
                assert_wrong::<T>(&with(&zeros(*least).replacen('A', "+", 1)));
            }
        }
    }
    let mut unknown = full.clone();
    unknown.push(("description", "null".to_owned()));
    assert_wrong::<T>(&object(&unknown));
    let values: Vec<_> = full.iter().map(|(_, value)| value.as_str()).collect();
    for wrong in [
        &format!("[{}]", values.join(",")),
        "{}",
        "[]",
        "null",
        r#""""#,
    ] {
        assert_wrong::<T>(wrong);
    }
}

/// None of these members may be `null`.
fn assert_no_null<T: Serialize + DeserializeOwned>(members: &[&'static str], text: &str) {
    for name in members {
        // The value ends at the next member or at the end: none here has a comma.
        let (before, after) = text.split_once(&format!("\"{name}\":")).unwrap();
        let end = after.find([',', '}']).unwrap();
        assert_wrong::<T>(&format!("{before}\"{name}\":null{}", &after[end..]));
    }
}

fn account(openpgp: u32) -> String {
    object(&[
        (
            "deviceId",
            r#""303132333435363738393a3b3c3d3e3f""#.to_owned(),
        ),
        ("devicePublicKey", zeros(32)),
        ("registrationUpload", zeros(192)),
        ("recoveryPublicKey", zeros(32)),
        ("wrappedArks", zeros(213)),
        ("wrappedOpenpgp", zeros(openpgp)),
        ("wrappedMek", zeros(126)),
        ("wrappedThreadHmac", zeros(132)),
        ("wrappedAik", zeros(124)),
        ("signedDeviceList", zeros(247)),
        ("enrolmentBinding", zeros(244)),
    ])
}

#[test]
fn the_bodies_of_an_enrolment() {
    assert_members::<RegistrationStart>(&[("registrationRequest", Bytes(32))]);
    assert_members::<RegistrationStartAnswer>(&[("registrationResponse", Bytes(64))]);
    assert_members::<EnrolAccount>(&[
        ("deviceId", DEVICE),
        ("devicePublicKey", Bytes(32)),
        ("registrationUpload", Bytes(192)),
        ("recoveryPublicKey", Bytes(32)),
        ("wrappedArks", Bytes(213)),
        ("wrappedOpenpgp", Between(97, 65_632)),
        ("wrappedMek", Bytes(126)),
        ("wrappedThreadHmac", Bytes(132)),
        ("wrappedAik", Bytes(124)),
        ("signedDeviceList", Bytes(247)),
        ("enrolmentBinding", Bytes(244)),
    ]);
    let names = [
        "deviceId",
        "wrappedArks",
        "wrappedOpenpgp",
        "enrolmentBinding",
    ];
    assert_no_null::<EnrolAccount>(&names, &account(97));
}

/// SCR-070, decision 6: the body has at most 98,304 bytes.
#[test]
fn the_largest_body_of_an_enrolment_fits_and_one_byte_more_does_not() {
    let largest = account(65_632);
    assert_eq!(largest.len(), 89_553);
    let read_with = |bytes, text: &str| {
        let mut budget = Budget {
            bytes,
            items: 11,
            depth: 1,
        };
        let result = read::<EnrolAccount>(text.as_bytes(), &mut budget);
        (result.err(), budget.bytes)
    };
    assert_eq!(read_with(98_304, &largest), (None, 98_304 - 89_553));
    assert_eq!(read_with(89_553, &largest), (None, 0));
    let spent = (Some(Error::BytesSpent), 89_552);
    assert_eq!(read_with(89_552, &largest), spent);
    assert_wrong::<EnrolAccount>(&account(65_633));
    // White space up to the limit of the call, and one more.
    let spaces: String = (89_553..98_304).map(|_| ' ').collect();
    assert_eq!(read_with(98_304, &format!("{largest}{spaces}")), (None, 0));
    let spent = (Some(Error::BytesSpent), 98_304);
    assert_eq!(read_with(98_304, &format!("{largest}{spaces} ")), spent);
}

#[test]
fn the_bodies_of_a_link() {
    assert_members::<LinkCreate>(&[("linkKey", Bytes(32))]);
    assert_members::<LinkCreateAnswer>(&[("expires", TIME)]);
    assert_members::<LinkDevice>(&[("handover", Bytes(1432))]);
    assert_members::<LinkPending>(&[("linkKey", Bytes(32))]);
    assert_members::<LinkPendingAnswer>(&[("handover", Bytes(1432))]);
    assert_same::<LinkPendingAnswer>(r#"{"handover":null}"#);
    assert_no_null::<LinkDevice>(&["handover"], r#"{"handover":""}"#);
    assert_members::<LinkReveal>(&[("linkKey", Bytes(32)), ("r", Bytes(32))]);
    assert_members::<LinkApprove>(&[
        ("linkKey", Bytes(32)),
        ("sealed", Bytes(1268)),
        ("approval", Bytes(264)),
        ("signedDeviceList", LIST),
        ("ifUnchanged", Bytes(32)),
    ]);
}

#[test]
fn a_link_waits_or_is_approved() {
    let waiting = r#"{"state":"waiting"}"#;
    let revealed = format!(r#"{{"state":"waiting","r":{}}}"#, zeros(32));
    assert_same::<LinkCollected>(waiting);
    assert_same::<LinkCollected>(&revealed);
    assert_members::<LinkCollected>(&[
        (
            "state",
            Json(r#""approved""#, &[r#""waiting""#, r#""Approved""#, "null"]),
        ),
        ("sealed", Bytes(1268)),
        ("approval", Bytes(264)),
        ("signedDeviceList", LIST),
    ]);
    for wrong in [
        r#"{"state":"waiting","r":null}"#.to_owned(),
        r#"{"state":"approved"}"#.to_owned(),
        r#"{"state":""}"#.to_owned(),
        format!(r#"{{"state":"waiting","r":{}}}"#, zeros(31)),
        format!(r#"{{"state":"waiting","sealed":{}}}"#, zeros(1268)),
        format!(r#"{{"state":"waiting","approval":{}}}"#, zeros(264)),
        format!(r#"{{"state":"waiting","signedDeviceList":{}}}"#, zeros(1)),
        format!(
            r#"{{"state":"approved","r":{},"sealed":{},"approval":{},"signedDeviceList":{}}}"#,
            zeros(32),
            zeros(1268),
            zeros(264),
            zeros(1)
        ),
    ] {
        assert_wrong::<LinkCollected>(&wrong);
    }
}

const HASHES: [(&str, Is); 7] = [
    ("wrappedArks", Bytes(32)),
    ("wrappedOpenpgp", Bytes(32)),
    ("wrappedMek", Bytes(32)),
    ("wrappedThreadHmac", Bytes(32)),
    ("wrappedAik", Bytes(32)),
    ("signedDeviceList", Bytes(32)),
    ("enrolmentBinding", Bytes(32)),
];

/// All of them zero.
const ALL_HASHES: &str = r#"{"wrappedArks":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","wrappedOpenpgp":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","wrappedMek":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","wrappedThreadHmac":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","wrappedAik":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","signedDeviceList":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","enrolmentBinding":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#;

#[test]
fn the_answer_with_the_wraps() {
    assert_members::<RecoveryHashes>(&HASHES);
    assert_members::<RecoveryWrapAnswer>(&[
        ("wrappedArks", Bytes(213)),
        ("wrappedOpenpgp", Between(97, 65_632)),
        ("wrappedMek", Bytes(126)),
        ("wrappedThreadHmac", Bytes(132)),
        ("wrappedAik", Bytes(124)),
        ("signedDeviceList", LIST),
        ("enrolmentBinding", Bytes(244)),
        ("hashes", Json(ALL_HASHES, &["{}", "null", "[]"])),
    ]);
}

#[test]
fn the_body_of_a_recovery() {
    assert_members::<RecoveryDevice>(&[
        ("deviceId", DEVICE),
        ("devicePublicKey", Bytes(32)),
        ("registrationUpload", Bytes(192)),
        ("signedDeviceList", LIST),
        ("revoke", Json("[]", &["null", "{}", r#"["a"]"#, r#""""#])),
        ("ifUnchanged", Bytes(32)),
    ]);
}

#[test]
fn a_recovery_revokes_at_most_16_devices_and_none_twice() {
    let body = |ids: &[u8]| {
        let ids: Vec<_> = ids.iter().map(|id| format!(r#""{id:032x}""#)).collect();
        object(&[
            ("deviceId", format!(r#""{:032x}""#, 99)),
            ("devicePublicKey", zeros(32)),
            ("registrationUpload", zeros(192)),
            ("signedDeviceList", zeros(1)),
            ("revoke", format!("[{}]", ids.join(","))),
            ("ifUnchanged", zeros(32)),
        ])
    };
    let ids: Vec<_> = (0..17).rev().collect();
    // In the order that was given.
    assert_same::<RecoveryDevice>(&body(&ids[..1]));
    assert_same::<RecoveryDevice>(&body(&ids[..16]));
    assert_wrong::<RecoveryDevice>(&body(&ids));
    assert_wrong::<RecoveryDevice>(&body(&[1, 2, 1]));
}

const UUID: &str = r#""00010203-0405-0607-0809-0a0b0c0d0e0f""#;

#[test]
fn the_arguments_for_an_invite() {
    const NUMBERS: &[&str] = &["-1", "null", "9007199254740992", "0.5"];
    assert_members::<InviteCreate>(&[
        (
            "accountUuid",
            Json(
                UUID,
                &[r#""install""#, r#""AAECAwQFBgcICQoLDA0ODw""#, "null"],
            ),
        ),
        ("inviteKey", Bytes(32)),
        ("login", Json(r#""b""#, &["null", "0"])),
        ("role", Json(r#""member""#, &[r#""Member""#, "null"])),
        ("quotaBytes", Json("10737418240", NUMBERS)),
        ("outboundPerDay", Json("500", NUMBERS)),
        ("expiresIn", Json("86400", &["0", "86401", "-1", "null"])),
    ]);
    let create = |expires| {
        let key = zeros(32);
        format!(
            r#"{{"accountUuid":{UUID},"inviteKey":{key},"login":"b","role":"owner","quotaBytes":0,"outboundPerDay":0,"expiresIn":{expires}}}"#
        )
    };
    assert_same::<InviteCreate>(&create(1));
    let create = create(86_400);
    for text in [
        r#"{"accountId":"install"}"#,
        r#"{"accountId":"install","create":{},"destroy":[]}"#,
        &format!(r#"{{"accountId":"install","create":{{"k1":{create}}}}}"#),
        &format!(r#"{{"accountId":"install","destroy":[{UUID}]}}"#),
    ] {
        assert_same::<InviteSet>(text);
    }
    for wrong in [
        "{}",
        r#"{"accountId":"install","create":null}"#,
        r#"{"accountId":"install","destroy":null}"#,
        r#"{"accountId":"install","destroy":["k1"]}"#,
        r#"{"accountId":"install","create":{"k1":null}}"#,
        r#"{"accountId":"install","update":{}}"#,
        &format!(r#"{{"accountId":{UUID}}}"#),
        &format!(r#"{{"accountId":"install","create":{{"a b":{create}}}}}"#),
    ] {
        assert_wrong::<InviteSet>(wrong);
    }
}

#[test]
fn the_answer_for_an_invite() {
    const NONE: &[&str] = &["null", "[0]"];
    assert_members::<InviteCreated>(&[("id", Json(UUID, &["null"])), ("expires", TIME)]);
    assert_members::<InviteSetAnswer>(&[
        ("accountId", Json(r#""install""#, &[UUID])),
        (
            "created",
            Json(
                r#"{"k1":{"id":"00010203-0405-0607-0809-0a0b0c0d0e0f","expires":1798502400}}"#,
                NONE,
            ),
        ),
        (
            "notCreated",
            Json(
                r#"{"k2":{"type":"invalidProperties","properties":["accountUuid"]}}"#,
                NONE,
            ),
        ),
        ("destroyed", Json("[]", &["null", r#"["k1"]"#])),
        (
            "notDestroyed",
            Json(
                r#"{"00010203-0405-0607-0809-0a0b0c0d0e0f":{"type":"notFound"}}"#,
                NONE,
            ),
        ),
    ]);
}

/// A value whose members differ, so that no two of one type can change places without a word.
#[test]
fn a_member_is_that_of_its_name() {
    let text = write(&LinkReveal {
        link_key: FixedBytes([0; 32]),
        r: FixedBytes([255; 32]),
    });
    let text = String::from_utf8(text.unwrap()).unwrap();
    assert!(text.starts_with(r#"{"linkKey":"AAAA"#) && text.contains(r#""r":"____"#));

    let create = InviteCreate {
        account_uuid: AccountId([1; 16]),
        invite_key: FixedBytes([0; 32]),
        login: "b".to_owned(),
        role: AccountRole::Admin,
        quota_bytes: 7.try_into().unwrap(),
        outbound_per_day: 8.try_into().unwrap(),
        expires_in: 9.try_into().unwrap(),
    };
    let id = CreationId::from_text("k1", &mut AMPLE.clone()).unwrap();
    let set = InviteSet {
        account_id: crate::Install,
        create: Some(BTreeMap::from([(id, create)])),
        destroy: None,
    };
    let text = String::from_utf8(write(&set).unwrap()).unwrap();
    assert!(text.ends_with(r#""quotaBytes":7,"outboundPerDay":8,"expiresIn":9}}}"#));

    let approved = LinkCollected::Approved(Box::new(LinkApproved {
        sealed: FixedBytes([0xe1; 1268]),
        approval: FixedBytes([0; 264]),
        signed_device_list: crate::Bytes(vec![1]).try_into().unwrap(),
    }));
    let text = String::from_utf8(write(&approved).unwrap()).unwrap();
    assert!(text.starts_with(r#"{"state":"approved","sealed":"4eHh"#));
    assert!(text.ends_with(r#"","signedDeviceList":"AQ"}"#));
}

/// Of the two constants the one in the `impl` for the type wins, where its bound holds.
#[test]
fn inv_7_no_type_of_joining_has_a_debug_text() {
    use core::fmt::Debug;
    use core::marker::PhantomData;

    struct Shown<T>(PhantomData<T>);
    impl<T: Debug> Shown<T> {
        const DEBUG: bool = true;
    }
    trait Otherwise {
        const DEBUG: bool = false;
    }
    impl<T> Otherwise for Shown<T> {}
    macro_rules! assert_silent {
        ($($type:ty)*) => {$(
            assert!(!Shown::<$type>::DEBUG, stringify!($type));
        )*};
    }
    assert_silent!(crate::Host crate::InviteText crate::LinkText);
    assert_silent!(RegistrationStart RegistrationStartAnswer EnrolAccount);
    assert_silent!(LinkCreate LinkCreateAnswer LinkDevice LinkPending LinkPendingAnswer LinkReveal);
    assert_silent!(LinkApprove LinkApproved LinkCollected);
    assert_silent!(RecoveryWrapAnswer RecoveryHashes RecoveryDevice);
    assert_silent!(InviteCreate InviteCreated InviteSet InviteSetAnswer);
    // The search itself works.
    assert_eq!([Shown::<AccountId>::DEBUG], [true]);
}
