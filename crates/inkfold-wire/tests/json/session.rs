//! The Session object (SCR-060, decision 2).

use std::fmt::Debug;
use std::marker::PhantomData;

use inkfold_wire::{
    Account, AccountCapabilities, AccountId, Capabilities, CoreCapability, Empty, Error,
    FixedBytes, Session, SubmissionCapability, UnsignedInt, WebSocketCapability, write,
};
use proptest::collection::vec;
use proptest::option;
use proptest::prelude::*;

use crate::support::{assert_object_only, assert_refused, assert_same_text, read_as};

const ID: &str = "00010203-0405-0607-0809-0a0b0c0d0e0f";
const OTHER: &str = "00010203-0405-0607-0809-0a0b0c0d0e10";
const STATE: &str = "_fIkOUlFz8r8WM1WTbcDiGmVLKBZys_zOCwEDRbU0FI";

/// The example of SCR-060 as it stands there: each line without the spaces in front, and no line breaks.
fn example() -> String {
    r#"{"capabilities":{
   "urn:ietf:params:jmap:core":{"maxSizeUpload":75497472,"maxConcurrentUpload":4,"maxSizeRequest":1048576,"maxConcurrentRequests":4,
     "maxCallsInRequest":16,"maxObjectsInGet":256,"maxObjectsInSet":256,"collationAlgorithms":[]},
   "urn:ietf:params:jmap:submission":{},
   "urn:ietf:params:jmap:websocket":{"url":"wss://vault.example.org/jmap/ws","supportsPush":true},
   "urn:x-inkfoldmail:crypto":{},
   "urn:x-inkfoldmail:admin":{}},
 "accounts":{"00010203-0405-0607-0809-0a0b0c0d0e0f":{"name":"alice","isPersonal":true,"isReadOnly":false,
   "accountCapabilities":{"urn:ietf:params:jmap:submission":{"maxDelayedSend":604800,"submissionExtensions":{}},
     "urn:x-inkfoldmail:crypto":{}}}},
 "primaryAccounts":{"urn:ietf:params:jmap:submission":"00010203-0405-0607-0809-0a0b0c0d0e0f",
   "urn:x-inkfoldmail:crypto":"00010203-0405-0607-0809-0a0b0c0d0e0f"},
 "username":"alice",
 "apiUrl":"https://vault.example.org/jmap",
 "downloadUrl":"https://vault.example.org/jmap/download/{accountId}/{blobId}/{type}/{name}",
 "uploadUrl":"https://vault.example.org/jmap/upload/{accountId}",
 "state":"_fIkOUlFz8r8WM1WTbcDiGmVLKBZys_zOCwEDRbU0FI"}"#
        .lines()
        .map(str::trim_start)
        .collect()
}

fn number(value: u64) -> Result<UnsignedInt, Error> {
    value.try_into()
}

/// The values of the example.
fn session() -> Result<Session, Error> {
    Ok(Session {
        capabilities: Capabilities {
            core: Some(CoreCapability {
                max_size_upload: number(75_497_472)?,
                max_concurrent_upload: number(4)?,
                max_size_request: number(1_048_576)?,
                max_concurrent_requests: number(4)?,
                max_calls_in_request: number(16)?,
                max_objects_in_get: number(256)?,
                max_objects_in_set: number(256)?,
                collation_algorithms: [],
            }),
            submission: Some(Empty {}),
            websocket: Some(WebSocketCapability {
                url: "wss://vault.example.org/jmap/ws".to_owned(),
                supports_push: true,
            }),
            crypto: Some(Empty {}),
            admin: Some(Empty {}),
        },
        account_id: AccountId([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]),
        account: Account {
            name: "alice".to_owned(),
            is_personal: true,
            is_read_only: false,
            capabilities: AccountCapabilities {
                submission: Some(SubmissionCapability {
                    max_delayed_send: number(604_800)?,
                    submission_extensions: Empty {},
                }),
                crypto: Some(Empty {}),
            },
        },
        username: "alice".to_owned(),
        api_url: "https://vault.example.org/jmap".to_owned(),
        download_url: "https://vault.example.org/jmap/download/{accountId}/{blobId}/{type}/{name}"
            .to_owned(),
        upload_url: "https://vault.example.org/jmap/upload/{accountId}".to_owned(),
        state: read_as(format!(r#""{STATE}""#))?,
    })
}

fn text(session: &Session) -> String {
    write(session).map_or_else(
        |error| error.to_string(),
        |bytes| String::from_utf8_lossy(&bytes).into_owned(),
    )
}

/// The example with `from` in it, which stands there once, replaced by `to`.
fn changed(from: &str, to: &str) -> String {
    let example = example();
    assert_eq!(example.matches(from).count(), 1, "{from}");
    example.replace(from, to)
}

#[test]
fn the_example_of_scr_060_is_written_byte_for_byte() {
    assert_eq!(text(&session().unwrap()), example());
    assert_eq!(read_as(example()), Ok(session().unwrap()));
}

/// The state of the example is the SHA-256 of these bytes. This crate has no hash: `plan/status/T02d2.md` has
/// the command that computes it from the text in SCR-060.
#[test]
fn the_bytes_for_the_hash_have_an_empty_state_and_nothing_else_changed() {
    let expected = changed(STATE, "");
    assert_eq!(expected.len(), 1063);
    let mut session = session().unwrap();
    assert_eq!(session.without_state().unwrap(), expected.as_bytes());
    session.state = FixedBytes([7; 32]);
    assert_eq!(session.without_state().unwrap(), expected.as_bytes());
}

#[test]
fn a_capability_that_is_not_served_is_left_out_and_never_null() {
    let mut session = session().unwrap();
    session.capabilities.admin = None;
    session.capabilities.websocket = None;
    let expected = changed(r#","urn:x-inkfoldmail:admin":{}"#, "").replace(
        r#""urn:ietf:params:jmap:websocket":{"url":"wss://vault.example.org/jmap/ws","supportsPush":true},"#,
        "",
    );
    assert_eq!(text(&session), expected);
    assert_eq!(read_as(&expected), Ok(session.clone()));

    session.capabilities = Capabilities {
        core: None,
        submission: None,
        websocket: None,
        crypto: None,
        admin: None,
    };
    session.account.capabilities.submission = None;
    let written = text(&session);
    assert!(
        written.starts_with(r#"{"capabilities":{},"accounts""#),
        "{written}"
    );
    let account = format!(
        r#""accountCapabilities":{{"urn:x-inkfoldmail:crypto":{{}}}}}}}},"primaryAccounts":{{"urn:x-inkfoldmail:crypto":"{ID}"}},"#
    );
    assert!(written.contains(&account), "{written}");
    assert_eq!(read_as(&written), Ok(session.clone()));

    session.account.capabilities.crypto = None;
    let written = text(&session);
    let account = r#""accountCapabilities":{}}},"primaryAccounts":{},"#;
    assert!(written.contains(account), "{written}");
    assert_eq!(read_as(&written), Ok(session));
}

#[test]
fn a_capability_that_is_null_is_refused() {
    for (from, to) in [
        (
            r#""urn:x-inkfoldmail:admin":{}"#,
            r#""urn:x-inkfoldmail:admin":null"#,
        ),
        (
            r#""urn:x-inkfoldmail:crypto":{},"urn:x-inkfoldmail:admin""#,
            r#""urn:x-inkfoldmail:crypto":null,"urn:x-inkfoldmail:admin""#,
        ),
        (
            r#""urn:ietf:params:jmap:submission":{},"#,
            r#""urn:ietf:params:jmap:submission":null,"#,
        ),
        (
            r#"{"url":"wss://vault.example.org/jmap/ws","supportsPush":true}"#,
            "null",
        ),
        (
            r#"{"maxSizeUpload":75497472,"maxConcurrentUpload":4,"maxSizeRequest":1048576,"maxConcurrentRequests":4,"maxCallsInRequest":16,"maxObjectsInGet":256,"maxObjectsInSet":256,"collationAlgorithms":[]}"#,
            "null",
        ),
    ] {
        assert_refused::<Session>(&[&changed(from, to)]);
    }
    // In the account, where the entry of `primaryAccounts` is taken out too, so that only the `null` is wrong.
    let submission = r#"{"maxDelayedSend":604800,"submissionExtensions":{}}"#;
    let primary = format!(r#""urn:ietf:params:jmap:submission":"{ID}","#);
    let crypto = format!(r#","urn:x-inkfoldmail:crypto":"{ID}""#);
    assert_refused::<Session>(&[
        &changed(submission, "null").replace(&primary, ""),
        &changed(
            r#""urn:x-inkfoldmail:crypto":{}}}}"#,
            r#""urn:x-inkfoldmail:crypto":null}}}"#,
        )
        .replace(&crypto, ""),
        // And in `primaryAccounts`, where the capability is taken out of the account.
        &changed(
            &format!(r#""urn:ietf:params:jmap:submission":{submission},"#),
            "",
        )
        .replace(&primary, r#""urn:ietf:params:jmap:submission":null,"#),
        &changed(r#","urn:x-inkfoldmail:crypto":{}}}}"#, "}}}")
            .replace(&crypto, r#","urn:x-inkfoldmail:crypto":null"#),
    ]);
}

#[test]
fn inv_11_no_account_two_accounts_and_another_one_are_refused() {
    let example = example();
    let start = example.find(r#""accounts":{"#).unwrap() + r#""accounts":{"#.len();
    let end = example.find(r#"},"primaryAccounts""#).unwrap();
    let account = &example[start..end];
    let second = account.replace(ID, OTHER);
    let primary = |name: &str, id: &str| format!(r#""{name}":"{id}""#);
    let submission = |id| primary("urn:ietf:params:jmap:submission", id);
    let crypto = |id| primary("urn:x-inkfoldmail:crypto", id);
    assert_refused::<Session>(&[
        &changed(account, ""),
        &changed(account, &format!("{account},{second}")),
        &changed(account, &format!("{second},{account}")),
        // `primaryAccounts` names another one.
        &changed(account, &second),
        &changed(&submission(ID), &submission(OTHER)),
        &changed(&crypto(ID), &crypto(OTHER)),
        // It does not name the account for each of its capabilities, or for one that it does not have.
        &changed(&format!("{},{}", submission(ID), crypto(ID)), ""),
        &changed(&format!("{},", submission(ID)), ""),
        &changed(&format!(",{}", crypto(ID)), ""),
        &changed(
            r#""urn:ietf:params:jmap:submission":{"maxDelayedSend":604800,"submissionExtensions":{}},"#,
            "",
        ),
    ]);
}

#[test]
fn an_unknown_member_is_refused_in_each_object() {
    for (from, to) in [
        (
            r#""state":"#,
            r#""eventSourceUrl":"https://vault.example.org/events","state":"#,
        ),
        (r#"{"capabilities":"#, r#"{"a":1,"capabilities":"#),
        (
            r#""urn:x-inkfoldmail:admin":{}"#,
            r#""urn:x-inkfoldmail:admin":{"a":1}"#,
        ),
        (
            r#""urn:x-inkfoldmail:admin":{}"#,
            r#""urn:ietf:params:jmap:mail":{}"#,
        ),
        (r#""maxSizeUpload":"#, r#""a":1,"maxSizeUpload":"#),
        (r#""supportsPush":"#, r#""a":1,"supportsPush":"#),
        (r#""isPersonal":"#, r#""a":1,"isPersonal":"#),
        (r#""maxDelayedSend":"#, r#""a":1,"maxDelayedSend":"#),
        (
            r#""submissionExtensions":{}"#,
            r#""submissionExtensions":{"a":[]}"#,
        ),
        (
            r#""accountCapabilities":{"#,
            r#""accountCapabilities":{"urn:x-inkfoldmail:admin":{},"#,
        ),
        (r#""primaryAccounts":{"#, r#""primaryAccounts":{"a":"b","#),
        (
            r#""collationAlgorithms":[]"#,
            r#""collationAlgorithms":["i;octet"]"#,
        ),
    ] {
        assert_refused::<Session>(&[&changed(from, to)]);
    }
}

#[test]
fn a_member_that_is_missing_is_refused() {
    for member in [
        r#""maxSizeUpload":75497472,"#,
        r#""maxConcurrentUpload":4,"#,
        r#""maxSizeRequest":1048576,"#,
        r#""maxConcurrentRequests":4,"#,
        r#""maxCallsInRequest":16,"#,
        r#""maxObjectsInGet":256,"#,
        r#""maxObjectsInSet":256,"#,
        r#","collationAlgorithms":[]"#,
        r#""url":"wss://vault.example.org/jmap/ws","#,
        r#","supportsPush":true"#,
        r#""name":"alice","#,
        r#""isPersonal":true,"#,
        r#""isReadOnly":false,"#,
        r#""maxDelayedSend":604800,"#,
        r#","submissionExtensions":{}"#,
        r#""username":"alice","#,
        r#""apiUrl":"https://vault.example.org/jmap","#,
        r#""downloadUrl":"https://vault.example.org/jmap/download/{accountId}/{blobId}/{type}/{name}","#,
        r#""uploadUrl":"https://vault.example.org/jmap/upload/{accountId}","#,
        r#","state":"_fIkOUlFz8r8WM1WTbcDiGmVLKBZys_zOCwEDRbU0FI""#,
    ] {
        assert_refused::<Session>(&[&changed(member, "")]);
    }
}

#[test]
fn a_value_of_the_wrong_kind_is_refused() {
    for (from, to) in [
        (
            r#""urn:x-inkfoldmail:admin":{}"#,
            r#""urn:x-inkfoldmail:admin":[]"#,
        ),
        (
            r#""submissionExtensions":{}"#,
            r#""submissionExtensions":[]"#,
        ),
        (
            r#"{"maxDelayedSend":604800,"submissionExtensions":{}}"#,
            "[604800,{}]",
        ),
        ("604800", "-1"),
        ("604800", "9007199254740992"),
        ("75497472", "75497472.0"),
        (STATE, ""),
        (STATE, "_fIkOUlFz8r8WM1WTbcDiGmVLKBZys_zOCwEDRbU0F"),
    ] {
        assert_refused::<Session>(&[&changed(from, to)]);
    }
    assert_refused::<Session>(&["null", "{}", "[]"]);
    assert_same_text::<Session>(&changed("604800", "9007199254740991"));
}

#[test]
fn inv_5_an_array_for_the_whole_object_is_refused() {
    // The values of the object without their names.
    let fields: serde_json::Value = serde_json::from_str(&example()).unwrap();
    let values: Vec<_> = [
        "capabilities",
        "accounts",
        "primaryAccounts",
        "username",
        "apiUrl",
        "downloadUrl",
        "uploadUrl",
        "state",
    ]
    .map(|name| fields[name].to_string())
    .into();
    let array = format!("[{}]", values.join(","));
    assert_object_only(&session().unwrap(), &example(), &[&array]);
}

#[test]
fn inv_7_neither_the_debug_text_nor_an_error_shows_a_value() {
    assert_eq!(format!("{:?}", session().unwrap()), "Session");
    for json in [
        changed(STATE, "MARKER"),
        changed(
            r#""primaryAccounts":{"#,
            r#""primaryAccounts":{"x":"MARKER","#,
        ),
        example().replace("alice", "MARKER").replace(STATE, ""),
    ] {
        let error = serde_json::from_str::<Session>(&json).unwrap_err();
        assert!(!format!("{error} {error:?}").contains("MARKER"), "{error}");
    }
}

/// They hold the login name and addresses. Of the two constants the one in the `impl` for the type wins, where
/// its bound holds.
#[test]
fn inv_7_the_parts_with_free_text_have_no_debug_text() {
    struct Shown<T>(PhantomData<T>);
    impl<T: Debug> Shown<T> {
        const DEBUG: bool = true;
    }
    trait Otherwise {
        const DEBUG: bool = false;
    }
    impl<T> Otherwise for Shown<T> {}

    let shown = [
        Shown::<Session>::DEBUG,
        Shown::<Account>::DEBUG,
        Shown::<Capabilities>::DEBUG,
        Shown::<WebSocketCapability>::DEBUG,
    ];
    assert_eq!(shown, [true, false, false, false]);
}

prop_compose! {
    fn any_session()(
        served in any::<[bool; 7]>(),
        numbers in vec((0..1_u64 << 53).prop_filter_map("in range", |n| number(n).ok()), 8),
        flags in any::<[bool; 3]>(),
        texts in vec(any::<String>(), 5),
        websocket in option::of(any::<String>()),
        id in any::<[u8; 16]>(),
        state in any::<[u8; 32]>(),
    ) -> Session {
        let empty = |at: usize| served[at].then_some(Empty {});
        let n = |at: usize| numbers[at];
        Session {
            capabilities: Capabilities {
                core: served[0].then(|| CoreCapability {
                    max_size_upload: n(0),
                    max_concurrent_upload: n(1),
                    max_size_request: n(2),
                    max_concurrent_requests: n(3),
                    max_calls_in_request: n(4),
                    max_objects_in_get: n(5),
                    max_objects_in_set: n(6),
                    collation_algorithms: [],
                }),
                submission: empty(1),
                websocket: websocket.map(|url| WebSocketCapability { url, supports_push: flags[0] }),
                crypto: empty(2),
                admin: empty(3),
            },
            account_id: AccountId(id),
            account: Account {
                name: texts[0].clone(),
                is_personal: flags[1],
                is_read_only: flags[2],
                capabilities: AccountCapabilities {
                    submission: served[4].then(|| SubmissionCapability {
                        max_delayed_send: n(7),
                        submission_extensions: Empty {},
                    }),
                    crypto: empty(5),
                },
            },
            username: texts[1].clone(),
            api_url: texts[2].clone(),
            download_url: texts[3].clone(),
            upload_url: texts[4].clone(),
            state: FixedBytes(state),
        }
    }
}

proptest! {
    #[test]
    fn inv_5_arbitrary_bytes_never_panic_as_a_session(bytes in vec(any::<u8>(), 0..200)) {
        let _ignored = read_as::<Session>(&bytes).is_ok();
    }

    #[test]
    fn a_session_written_and_read_again_is_the_same(session in any_session()) {
        prop_assert_eq!(read_as(write(&session).unwrap()), Ok(session));
    }
}
