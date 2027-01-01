//! `Mailbox/set`.

use crate::mailbox::two;
use crate::vault::{Vault, error, id};

/// The answer after `accountId`. Every list and map that is not named is empty.
fn done(states: (i64, i64), members: &[(&str, &str)]) -> String {
    let account = id(1);
    let (old, new) = (number('s', states.0), number('s', states.1));
    let mut answer = format!(r#"{{"accountId":"{account}","oldState":"{old}","newState":"{new}""#);
    for (name, empty) in [
        ("created", "{}"),
        ("notCreated", "{}"),
        ("updated", "{}"),
        ("notUpdated", "{}"),
        ("destroyed", "[]"),
        ("notDestroyed", "{}"),
    ] {
        let value = members.iter().find(|member| member.0 == name);
        let value = value.map_or(empty, |member| member.1);
        answer.extend([r#",""#, name, r#"":"#, value]);
    }
    answer.push('}');
    answer
}

/// A number of an id or a state as it stands in a request.
pub(crate) fn number(prefix: char, number: i64) -> String {
    const DIGITS: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUV";
    let digit = |n: i64| char::from(DIGITS[usize::try_from(n % 32).unwrap()]);
    let mut text = digit(number).to_string();
    let mut rest = number / 32;
    while rest > 0 {
        text.insert(0, digit(rest));
        rest /= 32;
    }
    format!("{prefix}{text}")
}

fn set(vault: &Vault, more: &str) -> String {
    vault.answer(1, "Mailbox/set", more)
}

fn refused(kind: &str) -> String {
    format!(r#"{{"type":"{kind}"}}"#)
}

fn property(name: &str) -> String {
    format!(r#"{{"type":"invalidProperties","properties":["{name}"]}}"#)
}

#[test]
fn the_example_of_scr_061() {
    let vault = Vault::new();
    two(&vault);
    let account = id(1);
    let call = format!(
        r#"["Mailbox/set",{{"accountId":"{account}","ifInState":"s2","create":{{"k1":{{"role":"sent","encName":"BwgJ","sort":2}}}},"update":{{"m2":{{"sort":9}}}},"destroy":["m1"]}},"c2"]"#
    );
    let expected = format!(
        r#"["Mailbox/set",{{"accountId":"{account}","oldState":"s2","newState":"s4","created":{{"k1":{{"id":"m3","parentId":null}}}},"notCreated":{{}},"updated":{{"m2":null}},"notUpdated":{{}},"destroyed":[],"notDestroyed":{{"m1":{{"type":"forbidden"}}}}}},"c2"]"#
    );
    assert_eq!(vault.request(1, &[call]), expected);
    let listed = vault.answer(1, "Mailbox/get", r#","ids":["m2","m3"]"#);
    assert!(
        listed.contains(r#""id":"m2","role":"junk","encName":"BAUG","parentId":null,"sort":9"#)
    );
    assert!(
        listed.contains(r#""id":"m3","role":"sent","encName":"BwgJ","parentId":null,"sort":2"#)
    );
}

#[test]
fn each_refusal_of_a_new_mailbox_has_its_name() {
    let vault = Vault::new();
    two(&vault);
    let creates = r#","create":{"a":{"role":"inbox","encName":"AQ"},"b":{"parentId":"m99","encName":"AQ"},"c":{"role":"trash","parentId":"m1","encName":"AQ"}}"#;
    let not_created = format!(
        r#"{{"a":{},"b":{}}}"#,
        property("role"),
        property("parentId")
    );
    assert_eq!(
        set(&vault, creates),
        done(
            (2, 3),
            &[
                ("created", r#"{"c":{"id":"m3","sort":0}}"#),
                ("notCreated", &not_created),
            ]
        )
    );
}

#[test]
fn the_257th_mailbox_is_over_quota() {
    let vault = Vault::new();
    vault.account(1);
    for _ in 0..255 {
        vault.mailbox(1, None, None);
    }
    let answer = set(
        &vault,
        r#","create":{"a":{"encName":"AQ"},"b":{"encName":"AQ"}}"#,
    );
    let not_created = format!(r#""notCreated":{{"b":{}}}"#, refused("overQuota"));
    assert!(answer.contains(r#""created":{"a":{"#), "{answer}");
    assert!(answer.contains(&not_created), "{answer}");
}

#[test]
fn each_refusal_of_a_change_has_its_name() {
    let vault = Vault::new();
    two(&vault);
    // m3 is above m4, which is above m5. m6 stands alone.
    vault.mailbox(1, None, None);
    vault.mailbox(1, None, Some(3));
    vault.mailbox(1, None, Some(4));
    vault.mailbox(1, None, None);
    // Circles of one, two and three, an unknown parent and an unknown mailbox.
    for (patch, key, why) in [
        (r#""m3":{"parentId":"m3"}"#, "m3", property("parentId")),
        (r#""m3":{"parentId":"m4"}"#, "m3", property("parentId")),
        (r#""m3":{"parentId":"m5"}"#, "m3", property("parentId")),
        (r#""m6":{"parentId":"m99"}"#, "m6", property("parentId")),
        (r#""m99":{"sort":1}"#, "m99", refused("notFound")),
    ] {
        let not_updated = format!(r#"{{"{key}":{why}}}"#);
        assert_eq!(
            set(&vault, &format!(r#","update":{{{patch}}}"#)),
            done((6, 6), &[("notUpdated", &not_updated)]),
            "{patch}"
        );
    }
    let mail = vault.deliver(1, 10);
    assert_eq!(mail, 1);
    vault.patch(
        1,
        &[(
            mail,
            crate::vault::patch(None, Some((6, true)), inkfold_store::Edit::Keep),
        )],
    );
    let answer = set(&vault, r#","destroy":["m2","m1","m3","m6","m99"]"#);
    let not_destroyed = format!(
        r#"{{"m1":{f},"m2":{f},"m3":{},"m6":{},"m99":{}}}"#,
        refused("mailboxHasChild"),
        refused("mailboxHasEmail"),
        refused("notFound"),
        f = refused("forbidden"),
    );
    assert_eq!(answer, done((6, 6), &[("notDestroyed", &not_destroyed)]));
}

#[test]
fn destroys_run_in_the_order_of_the_list() {
    let vault = Vault::new();
    two(&vault);
    vault.mailbox(1, None, None);
    vault.mailbox(1, None, Some(3));
    let not_destroyed = format!(r#"{{"m3":{}}}"#, refused("mailboxHasChild"));
    assert_eq!(
        set(&vault, r#","destroy":["m3","m4"]"#),
        done(
            (4, 5),
            &[("destroyed", r#"["m4"]"#), ("notDestroyed", &not_destroyed)]
        )
    );
    // The child first, then its parent, in one call: both go, and are told in that order.
    vault.mailbox(1, None, Some(3));
    let child = number('m', 6);
    assert_eq!(
        set(&vault, &format!(r#","destroy":["{child}","m3"]"#)),
        done((6, 8), &[("destroyed", &format!(r#"["{child}","m3"]"#))])
    );
}

#[test]
fn an_id_twice_in_destroy_is_answered_once() {
    let vault = Vault::new();
    two(&vault);
    vault.mailbox(1, None, None);
    assert_eq!(
        set(&vault, r#","destroy":["m3","m3"]"#),
        done((3, 4), &[("destroyed", r#"["m3"]"#)])
    );
}

#[test]
fn a_doubled_destroy_keeps_its_first_place() {
    let vault = Vault::new();
    two(&vault);
    vault.mailbox(1, None, None);
    vault.mailbox(1, None, Some(3));
    assert_eq!(
        set(&vault, r#","destroy":["m4","m3","m4"]"#),
        done((4, 6), &[("destroyed", r#"["m4","m3"]"#)])
    );
}

#[test]
fn an_id_in_update_and_destroy_is_destroyed() {
    let vault = Vault::new();
    two(&vault);
    vault.mailbox(1, None, None);
    let not_updated = format!(r#"{{"m3":{}}}"#, refused("willDestroy"));
    assert_eq!(
        set(&vault, r#","update":{"m3":{"sort":5}},"destroy":["m3"]"#),
        done(
            (3, 4),
            &[("notUpdated", &not_updated), ("destroyed", r#"["m3"]"#)]
        )
    );
}

#[test]
fn what_the_vault_defaulted_is_in_created() {
    let vault = Vault::new();
    two(&vault);
    let stored = [
        r#""role":null,"encName":"AQ","parentId":null,"sort":0"#,
        r#""role":null,"encName":"AQ","parentId":null,"sort":0"#,
        r#""role":"sent","encName":"AQ","parentId":null,"sort":0"#,
        r#""role":null,"encName":"AQ","parentId":null,"sort":0"#,
        r#""role":null,"encName":"AQ","parentId":"m1","sort":0"#,
        r#""role":null,"encName":"AQ","parentId":null,"sort":0"#,
        r#""role":null,"encName":"AQ","parentId":null,"sort":3"#,
        r#""role":"drafts","encName":"AQ","parentId":null,"sort":0"#,
        r#""role":"archive","encName":"AQ","parentId":null,"sort":0"#,
    ];
    for (n, (sent, told)) in [
        ("", r#","role":null,"parentId":null,"sort":0"#),
        (r#","role":null"#, r#","parentId":null,"sort":0"#),
        (r#","role":"sent""#, r#","parentId":null,"sort":0"#),
        (r#","parentId":null"#, r#","role":null,"sort":0"#),
        (r#","parentId":"m1""#, r#","role":null,"sort":0"#),
        (r#","sort":0"#, r#","role":null,"parentId":null"#),
        (r#","sort":3"#, r#","role":null,"parentId":null"#),
        (r#","role":"drafts""#, r#","parentId":null,"sort":0"#),
        (r#","role":"archive""#, r#","parentId":null,"sort":0"#),
    ]
    .into_iter()
    .enumerate()
    {
        let stored = stored[n];
        let n = i64::try_from(n).unwrap();
        let mailbox = number('m', 3 + n);
        let created = format!(r#"{{"k":{{"id":"{mailbox}"{told}}}}}"#);
        assert_eq!(
            set(
                &vault,
                &format!(r#","create":{{"k":{{"encName":"AQ"{sent}}}}}"#)
            ),
            done((2 + n, 3 + n), &[("created", &created)]),
            "{sent}"
        );
        let listed = vault.answer(1, "Mailbox/get", &format!(r#","ids":["{mailbox}"]"#));
        assert!(
            listed.contains(&format!(r#""id":"{mailbox}",{stored}"#)),
            "{sent}: {listed}"
        );
    }
}

#[test]
fn each_update_of_two_gets_its_own_result() {
    let vault = Vault::new();
    two(&vault);
    let not_updated = format!(r#"{{"m2":{}}}"#, property("parentId"));
    assert_eq!(
        set(
            &vault,
            r#","update":{"m1":{"sort":5},"m2":{"parentId":"m99"}}"#
        ),
        done(
            (2, 3),
            &[("updated", r#"{"m1":null}"#), ("notUpdated", &not_updated)]
        )
    );
}

#[test]
fn a_move_to_the_top_and_a_new_name() {
    let vault = Vault::new();
    two(&vault);
    vault.mailbox(1, None, Some(1));
    set(
        &vault,
        r#","update":{"m3":{"parentId":null,"encName":"CQk"}}"#,
    );
    let listed = vault.answer(1, "Mailbox/get", r#","ids":["m3"]"#);
    assert!(
        listed.contains(r#""encName":"CQk","parentId":null,"sort":0"#),
        "{listed}"
    );
    set(&vault, r#","update":{"m3":{"parentId":"m2"}}"#);
    set(&vault, r#","update":{"m3":{"sort":4}}"#);
    let listed = vault.answer(1, "Mailbox/get", r#","ids":["m3"]"#);
    assert!(listed.contains(r#""parentId":"m2","sort":4"#), "{listed}");
}

#[test]
fn an_old_state_changes_nothing() {
    let vault = Vault::new();
    two(&vault);
    for state in ["s1", "s3"] {
        let more = format!(r#","ifInState":"{state}","create":{{"k":{{"encName":"AQ"}}}}"#);
        assert_eq!(
            vault.call(1, "Mailbox/set", &more),
            error("stateMismatch"),
            "{state}"
        );
    }
    let asked = vault.asked();
    for more in [
        r#","unknown":1"#,
        r##","#destroy":{"resultOf":"c0","name":"Mailbox/get","path":"/ids"}"##,
        r#","ifInState":"s1","create":{"k":{}}"#,
        r#","ifInState":"s1","update":{"m1":{"role":"sent"}}"#,
        r#","ifInState":"s1","create":{"k":{"encName":"AQ","sort":null}}"#,
    ] {
        assert_eq!(
            vault.call(1, "Mailbox/set", more),
            error("invalidArguments"),
            "{more}"
        );
    }
    assert_eq!(vault.asked(), asked, "the store was asked");
    assert_eq!(set(&vault, r#","ifInState":null"#), done((2, 2), &[]));
}

/// Rule 8: an id that only the other account has is an id that nobody has.
#[test]
fn inv_11_a_mailbox_of_another_account_is_not_there() {
    let vault = Vault::new();
    vault.account(1);
    vault.account(2);
    vault.mailbox(1, Some("inbox"), None);
    for _ in 0..4 {
        vault.mailbox(2, None, None);
    }
    let other = vault.files(2);
    let opened = vault.asked_accounts().len();
    for more in [
        r#","create":{"k":{"encName":"AQ","parentId":"ID"}}"#,
        r#","update":{"m1":{"parentId":"ID"}}"#,
        r#","update":{"ID":{"sort":1}}"#,
        r#","destroy":["ID"]"#,
    ] {
        let one = set(&vault, &more.replace("ID", "m4"));
        let none = set(&vault, &more.replace("ID", "m9"));
        assert_eq!(one, none.replace("m9", "m4"), "{more}");
    }
    assert!(vault.asked_accounts()[opened..].iter().all(|a| *a == 1));
    assert!(vault.files(2) == other, "a file of account 2 changed");
}
