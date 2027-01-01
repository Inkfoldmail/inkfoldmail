#![forbid(unsafe_code)]
//! The member's calls that read mail (card T19a1), as whole requests on the real store and the real pool.
//! The expected bytes are typed from SCR-061.

// `cfg(test)` is always on here. Clippy allows `unwrap` in a helper only where it sees that.
#[cfg(test)]
mod changes;
#[cfg(test)]
mod email;
#[cfg(test)]
mod mailbox;
#[cfg(test)]
mod query;
#[cfg(test)]
mod quota;
#[cfg(test)]
mod set_email;
#[cfg(test)]
mod set_mailbox;
#[cfg(test)]
mod submission;
#[cfg(test)]
mod thread;
#[cfg(test)]
mod vault;

use std::fs;
use std::path::Path;

use vault::{Vault, error};

/// Rule 8, the structure half: a handler gets a handle and has no way to open an account itself.
#[test]
fn inv_11_no_handler_opens_an_account() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = vec![
        src.join("mail.rs"),
        src.join("keys.rs"),
        src.join("submission.rs"),
    ];
    files.extend(
        fs::read_dir(src.join("mail"))
            .unwrap()
            .map(|entry| entry.unwrap().path()),
    );
    assert_eq!(files.len(), 9, "a new file of this part is read here too");
    for file in files {
        let source = fs::read_to_string(&file).unwrap();
        for name in [
            "AuthContext",
            "MessageStore",
            "AccountStore",
            "AccountUuid",
            "made_by_vault_core",
        ] {
            assert!(!source.contains(name), "{name} in {}", file.display());
        }
    }
}

const METHODS: [&str; 5] = [
    "Mailbox/get",
    "Mailbox/changes",
    "EncryptedEmail/changes",
    "EncryptedEmail/query",
    "Thread/get",
];

/// The arguments beside `accountId` that each method needs.
fn needed(method: &str) -> &'static str {
    match method {
        "Mailbox/get" => r#","ids":null"#,
        "Thread/get" => r#","ids":[]"#,
        "EncryptedEmail/query" => "",
        _ => r#","sinceState":"s0""#,
    }
}

#[test]
fn bad_arguments_come_first() {
    let vault = Vault::new();
    vault.account(1);
    let reference = r##""#ids":{"resultOf":"c0","name":"Mailbox/get","path":"/ids"}"##;
    for method in METHODS {
        let good = needed(method);
        let mut bad = vec![
            format!(r#"{good},"unknown":1"#),
            format!("{good},{reference}"),
        ];
        match method {
            // A missing one. `query` has no required member but `accountId`, which the door asks for.
            "EncryptedEmail/query" => bad.push(r#","position":-1"#.to_owned()),
            _ => bad.push(String::new()),
        }
        for more in bad {
            let before = vault.asked();
            assert_eq!(
                vault.call(1, method, &more),
                error("invalidArguments"),
                "{method} {more}"
            );
            assert_eq!(vault.asked(), before, "the store was asked: {method}");
        }
    }
}

/// Rule 8, the behaviour half: the other account has more of everything, and its ids are ids that nobody has.
#[test]
fn inv_11_another_accounts_ids_are_ids_that_nobody_has() {
    let vault = Vault::new();
    vault.account(1);
    vault.account(2);
    vault.mailbox(1, Some("inbox"), None);
    for role in ["inbox", "junk", "sent", "trash"] {
        vault.mailbox(2, Some(role), None);
    }
    vault.deliver(1, 10);
    let theirs = vault.deliver(2, 10);
    vault.deliver(2, 11);
    vault.hint(2, &[theirs], [7; 32]);
    let other = vault.files(2);
    let asked = vault.asked_accounts();

    // Each pair: an id that only account 2 has, and one that nobody has, in the same place.
    let thread = |byte: u8| vault::hint_text([byte; 32]);
    let pairs = [
        (
            "Mailbox/get",
            r#","ids":["ID"]"#,
            "m4".to_owned(),
            "m9".to_owned(),
        ),
        (
            "EncryptedEmail/query",
            r#","filter":{"inMailbox":"ID"},"calculateTotal":true"#,
            "m4".to_owned(),
            "m9".to_owned(),
        ),
        ("Thread/get", r#","ids":["ID"]"#, thread(7), thread(9)),
    ];
    for (method, more, only_theirs, nobodys) in pairs {
        let one = vault.call(1, method, &more.replace("ID", &only_theirs));
        let none = vault.call(1, method, &more.replace("ID", &nobodys));
        assert_eq!(one, none.replace(&nobodys, &only_theirs), "{method}");
    }
    // Both logs have s0 and s1, and the other goes on from there: it would give more ids and a later state.
    let account = vault::id(1);
    for (method, first) in [("Mailbox/changes", "m1"), ("EncryptedEmail/changes", "e1")] {
        for (since, created) in [("s0", format!(r#""{first}""#)), ("s1", String::new())] {
            let expected = format!(
                r#"{{"accountId":"{account}","oldState":"{since}","newState":"s1","hasMoreChanges":false,"created":[{created}],"updated":[],"destroyed":[]}}"#
            );
            let more = format!(r#","sinceState":"{since}""#);
            assert_eq!(vault.answer(1, method, &more), expected);
        }
    }
    // What account 1 lists is its own one message.
    assert!(
        vault
            .call(1, "EncryptedEmail/query", "")
            .contains(r#""ids":["e1"]"#)
    );
    for account in vault.asked_accounts().into_iter().skip(asked.len()) {
        assert_eq!(account, 1, "another account was opened");
    }
    assert!(vault.files(2) == other, "a file of account 2 changed");
}

#[test]
fn inv_7_a_failure_shows_nothing() {
    let vault = Vault::new();
    vault.account(1);
    vault.mailbox(1, Some("secret-role"), None);
    for (method, more, kind) in [
        ("Mailbox/get", r#","ids":null"#, "serverFail"),
        (
            "Mailbox/changes",
            r#","sinceState":"s77""#,
            "cannotCalculateChanges",
        ),
        ("Thread/get", r#","ids":["secret"]"#, "invalidArguments"),
        ("Mailbox/get", r#","ids":["secret"]"#, "invalidArguments"),
    ] {
        assert_eq!(vault.call(1, method, more), error(kind), "{method} {more}");
    }
}
