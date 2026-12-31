//! `EmailSubmission` (card T25a): what needs no upload. The rest, with uploads and the test's time, is in
//! `src/submission/tests.rs`.

use std::fs;
use std::path::Path;

use crate::vault::{Vault, error};

#[test]
fn inv_11_no_submission_handler_opens_an_account() {
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/submission.rs");
    let source = fs::read_to_string(file).unwrap();
    for name in [
        "AuthContext",
        "MessageStore",
        "AccountStore",
        "AccountUuid",
        "made_by_vault_core",
    ] {
        assert!(!source.contains(name), "{name}");
    }
}

/// An entry of `create` with these recipients.
fn entry(recipients: &str) -> String {
    let id = "0".repeat(32);
    let key = "A".repeat(43);
    format!(
        r#","create":{{"k":{{"id":"{id}","blobId":"{id}","keyId":"{key}","recipientCount":{recipients}}}}}"#
    )
}

#[test]
fn bad_arguments_of_a_submission_come_first() {
    let vault = Vault::new();
    vault.account(1);
    let reference = r##","#ids":{"resultOf":"c0","name":"Mailbox/get","path":"/ids"}"##;
    let id = "0".repeat(32);
    let bad = [
        (
            "EmailSubmission/get",
            r#","ids":null,"unknown":1"#.to_owned(),
        ),
        ("EmailSubmission/get", format!(r#","ids":null{reference}"#)),
        ("EmailSubmission/get", String::new()),
        ("EmailSubmission/set", r#","unknown":1"#.to_owned()),
        ("EmailSubmission/set", reference.to_owned()),
        ("EmailSubmission/set", r#","destroy":[]"#.to_owned()),
        ("EmailSubmission/set", entry("0")),
        ("EmailSubmission/set", entry("101")),
        (
            "EmailSubmission/set",
            format!(r#","update":{{"{id}":{{"state":"queued"}}}}"#),
        ),
    ];
    for (method, more) in bad {
        let before = vault.asked();
        assert_eq!(
            vault.call(1, method, &more),
            error("invalidArguments"),
            "{method} {more}"
        );
        assert_eq!(vault.asked(), before, "the store was asked: {method}");
    }
    // 1 and 100 recipients pass: there is no such upload.
    for recipients in ["1", "100"] {
        let answer = vault.answer(1, "EmailSubmission/set", &entry(recipients));
        assert!(answer.contains("blobNotFound"), "{answer}");
    }
}

#[test]
fn inv_7_a_failure_of_a_submission_shows_nothing() {
    let vault = Vault::new();
    vault.account(1);
    for (method, more) in [
        ("EmailSubmission/get", r#","ids":["secret"]"#),
        ("EmailSubmission/set", r#","create":{"secret":{}}"#),
    ] {
        assert_eq!(
            vault.call(1, method, more),
            error("invalidArguments"),
            "{method}"
        );
    }
}
