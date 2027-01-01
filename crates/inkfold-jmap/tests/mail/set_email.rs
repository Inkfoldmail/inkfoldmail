//! `EncryptedEmail/set`.

use std::thread;

use crate::mailbox::two;
use crate::set_mailbox::number;
use crate::vault::{Vault, error, hint_text, id};

/// The answer after `accountId`. Every list and map that is not named is empty.
fn done(states: (i64, i64), members: &[(&str, &str)]) -> String {
    let account = id(1);
    let (old, new) = (number('s', states.0), number('s', states.1));
    let mut answer = format!(r#"{{"accountId":"{account}","oldState":"{old}","newState":"{new}""#);
    for (name, empty) in [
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

fn set(vault: &Vault, more: &str) -> String {
    vault.answer(1, "EncryptedEmail/set", more)
}

/// The inbox `m1`, the junk mailbox `m2`, and this many messages `e1`, `e2`, … in the inbox.
fn with_mail(messages: i64) -> Vault {
    let vault = Vault::new();
    two(&vault);
    for message in 1..=messages {
        assert_eq!(vault.deliver(1, 10), message);
    }
    vault
}

fn ids(vault: &Vault, filter: &str) -> String {
    let answer = vault.answer(1, "EncryptedEmail/query", &format!(r#","filter":{filter}"#));
    let ids = answer.split_once(r#""ids":"#).unwrap().1;
    ids.split_once(']').unwrap().0.to_owned() + "]"
}

fn changes(vault: &Vault, of: &str, since: i64) -> String {
    let more = format!(r#","sinceState":"{}""#, number('s', since));
    let answer = vault.answer(1, &format!("{of}/changes"), &more);
    answer
        .split_once(r#""hasMoreChanges":"#)
        .unwrap()
        .1
        .to_owned()
}

const NOT_FOUND: &str = r#"{"type":"notFound"}"#;
const WILL_DESTROY: &str = r#"{"type":"willDestroy"}"#;
const BAD_MAILBOXES: &str = r#"{"type":"invalidProperties","properties":["mailboxIds"]}"#;

/// SCR-061, 3.4, with our ids and states. `e8` of the example is destroyed: SCR-006, change 2.
#[test]
fn the_example_of_scr_061() {
    let vault = with_mail(2);
    vault.mailbox(1, None, None);
    let account = id(1);
    let call = format!(
        r#"["EncryptedEmail/set",{{"accountId":"{account}","update":{{"e1":{{"keywords/$flagged":true,"mailboxIds/m1":null,"mailboxIds/m3":true}}}},"destroy":["e2","e9"]}},"c0"]"#
    );
    let expected = format!(
        r#"["EncryptedEmail/set",{{"accountId":"{account}","oldState":"s2","newState":"s4","updated":{{"e1":null}},"notUpdated":{{}},"destroyed":["e2"],"notDestroyed":{{"e9":{{"type":"notFound"}}}}}},"c0"]"#
    );
    assert_eq!(vault.request(1, &[call]), expected);
    assert_eq!(
        ids(&vault, r#"{"inMailbox":"m3","hasKeyword":"$flagged"}"#),
        r#"["e1"]"#
    );
    assert_eq!(ids(&vault, r#"{"inMailbox":"m1"}"#), "[]");
}

#[test]
fn a_destroyed_message_is_gone_and_its_charge_is_given_back() {
    let vault = with_mail(0);
    let empty = vault.used(1);
    vault.deliver(1, 10);
    let one = vault.used(1);
    vault.deliver(1, 11);
    assert!(empty < one && one < vault.used(1));
    let files = vault.files(1).len();
    let not_destroyed = format!(r#"{{"e9":{NOT_FOUND}}}"#);
    assert_eq!(
        set(&vault, r#","destroy":["e2","e9"]"#),
        done(
            (2, 3),
            &[("destroyed", r#"["e2"]"#), ("notDestroyed", &not_destroyed)]
        )
    );
    assert_eq!(vault.used(1), one);
    assert_eq!(vault.files(1).len(), files - 1, "the body is still there");
    assert_eq!(ids(&vault, "{}"), r#"["e1"]"#);
    assert_eq!(
        changes(&vault, "EncryptedEmail", 2),
        r#"false,"created":[],"updated":[],"destroyed":["e2"]}"#
    );
}

#[test]
fn an_id_twice_in_destroy_is_answered_once() {
    let vault = with_mail(1);
    assert_eq!(
        set(&vault, r#","destroy":["e1","e1"]"#),
        done((1, 2), &[("destroyed", r#"["e1"]"#)])
    );
}

/// The new state is one above the old one: the update was not done before the message went.
#[test]
fn an_id_in_update_and_destroy_is_destroyed_and_not_updated() {
    let vault = with_mail(2);
    let not_updated = format!(r#"{{"e1":{WILL_DESTROY}}}"#);
    assert_eq!(
        set(
            &vault,
            r#","update":{"e1":{"keywords/$seen":true}},"destroy":["e1"]"#
        ),
        done(
            (2, 3),
            &[("notUpdated", &not_updated), ("destroyed", r#"["e1"]"#)]
        )
    );
    assert_eq!(ids(&vault, "{}"), r#"["e2"]"#);
}

#[test]
fn an_update_destroys_nothing() {
    let vault = with_mail(1);
    set(&vault, r#","update":{"e1":{"keywords/$seen":true}}"#);
    assert_eq!(ids(&vault, "{}"), r#"["e1"]"#);
}

#[test]
fn each_refusal_of_a_message_has_its_name() {
    let vault = with_mail(1);
    for more in [
        r#""mailboxIds/m1":null"#,
        r#""mailboxIds/m1":null,"mailboxIds/m2":true,"mailboxIds/m9":true"#,
        r#""mailboxIds/m9":true"#,
    ] {
        let not_updated = format!(r#"{{"e1":{BAD_MAILBOXES}}}"#);
        assert_eq!(
            set(&vault, &format!(r#","update":{{"e1":{{{more}}}}}"#)),
            done((1, 1), &[("notUpdated", &not_updated)]),
            "{more}"
        );
    }
    let not_updated = format!(r#"{{"e9":{NOT_FOUND}}}"#);
    assert_eq!(
        set(&vault, r#","update":{"e9":{}}"#),
        done((1, 1), &[("notUpdated", &not_updated)])
    );
    // Removed and another set in one patch.
    set(
        &vault,
        r#","update":{"e1":{"mailboxIds/m1":null,"mailboxIds/m2":true}}"#,
    );
    assert_eq!(ids(&vault, r#"{"inMailbox":"m2"}"#), r#"["e1"]"#);
}

#[test]
fn one_entry_of_three_fails_and_leaves_no_trace() {
    let vault = with_mail(3);
    let not_updated = format!(r#"{{"e2":{BAD_MAILBOXES}}}"#);
    assert_eq!(
        set(
            &vault,
            r#","update":{"e1":{"keywords/$seen":true},"e2":{"keywords/$seen":true,"mailboxIds/m9":true},"e3":{"keywords/$seen":true}}"#
        ),
        done(
            (3, 5),
            &[
                ("updated", r#"{"e1":null,"e3":null}"#),
                ("notUpdated", &not_updated)
            ]
        )
    );
    assert_eq!(ids(&vault, r#"{"notKeyword":"$seen"}"#), r#"["e2"]"#);
}

#[test]
fn each_update_of_two_gets_its_own_result() {
    let vault = with_mail(2);
    let not_updated = format!(r#"{{"e2":{BAD_MAILBOXES}}}"#);
    assert_eq!(
        set(
            &vault,
            r#","update":{"e1":{"keywords/$seen":true},"e2":{"mailboxIds/m9":true}}"#
        ),
        done(
            (2, 3),
            &[("updated", r#"{"e1":null}"#), ("notUpdated", &not_updated)]
        )
    );
}

#[test]
fn four_keys_are_one_change_and_null_takes_away() {
    let vault = with_mail(1);
    let hint = hint_text([7; 32]);
    let more = format!(
        r#","update":{{"e1":{{"keywords/$seen":true,"keywords/$draft":true,"mailboxIds/m2":true,"threadHint":"{hint}"}}}}"#
    );
    let updated = [("updated", r#"{"e1":null}"#)];
    assert_eq!(set(&vault, &more), done((1, 2), &updated));
    assert_eq!(
        changes(&vault, "EncryptedEmail", 1),
        r#"false,"created":[],"updated":["e1"],"destroyed":[]}"#
    );
    assert_eq!(
        changes(&vault, "Mailbox", 2),
        r#"false,"created":[],"updated":[],"destroyed":[]}"#
    );
    // Without effect.
    assert_eq!(set(&vault, &more), done((2, 2), &updated));
    assert_eq!(
        set(&vault, r#","update":{"e1":{}}"#),
        done((2, 2), &updated)
    );

    let thread = format!(r#","ids":["{hint}"]"#);
    assert!(
        vault
            .answer(1, "Thread/get", &thread)
            .contains(r#""emailIds":["e1"]"#)
    );
    set(
        &vault,
        r#","update":{"e1":{"keywords/$draft":null,"mailboxIds/m2":null,"threadHint":null}}"#,
    );
    assert!(
        vault
            .answer(1, "Thread/get", &thread)
            .contains(r#""list":[]"#)
    );
    assert_eq!(ids(&vault, r#"{"hasKeyword":"$draft"}"#), "[]");
    assert_eq!(ids(&vault, r#"{"inMailbox":"m2"}"#), "[]");
    assert_eq!(ids(&vault, r#"{"hasKeyword":"$seen"}"#), r#"["e1"]"#);
}

#[test]
fn two_devices_with_other_keywords_both_win() {
    let vault = with_mail(1);
    thread::scope(|scope| {
        for keyword in ["$seen", "$flagged"] {
            let vault = &vault;
            scope.spawn(move || {
                set(
                    vault,
                    &format!(r#","update":{{"e1":{{"keywords/{keyword}":true}}}}"#),
                );
            });
        }
    });
    for keyword in ["$seen", "$flagged"] {
        let filter = format!(r#"{{"hasKeyword":"{keyword}"}}"#);
        assert_eq!(ids(&vault, &filter), r#"["e1"]"#, "{keyword}");
    }
}

#[test]
fn an_old_state_changes_nothing() {
    let vault = with_mail(2);
    for state in ["s1", "s3"] {
        let more = format!(r#","ifInState":"{state}","destroy":["e1"]"#);
        assert_eq!(
            vault.call(1, "EncryptedEmail/set", &more),
            error("stateMismatch"),
            "{state}"
        );
    }
    assert_eq!(ids(&vault, "{}"), r#"["e2","e1"]"#);
    let asked = vault.asked();
    let bad = r#","ifInState":"s1","update":{"e1":{"keywords/$label":true}}"#;
    assert_eq!(
        vault.call(1, "EncryptedEmail/set", bad),
        error("invalidArguments")
    );
    assert_eq!(vault.asked(), asked, "the store was asked");
}

/// A delivery beside a `/set` with several entries is before its `oldState` or after its `newState`, so who
/// goes on from `newState` hears of it.
#[test]
fn a_delivery_beside_a_set_is_not_missed() {
    let vault = with_mail(3);
    // The state: three deliveries, then each round one delivery and three entries.
    let mut state = 3;
    for round in 0..16 {
        let value = if round % 2 == 0 { "true" } else { "null" };
        let patch = format!(r#"{{"keywords/$seen":{value}}}"#);
        let more = format!(r#","update":{{"e1":{patch},"e2":{patch},"e3":{patch}}}"#);
        let answer = thread::scope(|scope| {
            scope.spawn(|| vault.deliver(1, 11));
            set(&vault, &more)
        });
        let states = |old: i64| {
            format!(
                r#""oldState":"{}","newState":"{}""#,
                number('s', old),
                number('s', old + 3)
            )
        };
        let before = answer.contains(&states(state + 1));
        assert!(before || answer.contains(&states(state)), "{answer}");
        let new = state + 3 + i64::from(before);
        let heard = changes(&vault, "EncryptedEmail", new);
        assert_eq!(heard.contains(r#""created":[]"#), before, "{heard}");
        state += 4;
    }
}

#[test]
fn the_keys_of_a_patch_are_bounded() {
    let vault = with_mail(1);
    let keys = |count: i64| {
        let keys: Vec<_> = (100..100 + count)
            .map(|n| format!(r#""mailboxIds/{}":true"#, number('m', n)))
            .collect();
        format!(r#","update":{{"e1":{{{}}}}}"#, keys.join(","))
    };
    let not_updated = format!(r#"{{"e1":{BAD_MAILBOXES}}}"#);
    assert_eq!(
        set(&vault, &keys(256)),
        done((1, 1), &[("notUpdated", &not_updated)])
    );
    let asked = vault.asked();
    for more in [
        keys(257),
        r#","update":{"e1":{"keywords/free":true}}"#.to_owned(),
        r#","update":{"e1":{"mailboxIds":{"m1":true}}}"#.to_owned(),
        r#","update":{"e1":{"role":"sent"}}"#.to_owned(),
        r##","#destroy":{"resultOf":"c0","name":"Mailbox/get","path":"/ids"}"##.to_owned(),
    ] {
        assert_eq!(
            vault.call(1, "EncryptedEmail/set", &more),
            error("invalidArguments")
        );
    }
    assert_eq!(vault.asked(), asked, "the store was asked");
}

/// Ids run by number, `eV` before `e10`, and `destroyed` follows the list.
#[test]
fn the_order_of_keys() {
    let vault = with_mail(32);
    let (e31, e32) = (number('e', 31), number('e', 32));
    assert_eq!((e31.as_str(), e32.as_str()), ("eV", "e10"));
    let answer = set(&vault, r#","update":{"e10":{},"eV":{},"e2":{}}"#);
    assert!(
        answer.contains(r#""updated":{"e2":null,"eV":null,"e10":null}"#),
        "{answer}"
    );
    let answer = set(&vault, r#","destroy":["e10","e99","e2","eV"]"#);
    assert!(
        answer.contains(r#""destroyed":["e10","e2","eV"]"#),
        "{answer}"
    );
}

/// Rule 8: an id that only the other account has is an id that nobody has.
#[test]
fn inv_11_mail_of_another_account_is_not_there() {
    let vault = with_mail(1);
    vault.account(2);
    for _ in 0..4 {
        vault.mailbox(2, None, None);
    }
    vault.mailbox(2, Some("inbox"), None);
    vault.deliver(2, 10);
    vault.deliver(2, 11);
    let other = vault.files(2);
    let opened = vault.asked_accounts().len();
    for (more, theirs, nobodys) in [
        (r#","update":{"ID":{"keywords/$seen":true}}"#, "e2", "e9"),
        (r#","destroy":["ID"]"#, "e2", "e9"),
        (r#","update":{"e1":{"mailboxIds/ID":true}}"#, "m4", "m9"),
    ] {
        let one = set(&vault, &more.replace("ID", theirs));
        let none = set(&vault, &more.replace("ID", nobodys));
        assert_eq!(one, none.replace(nobodys, theirs), "{more}");
    }
    assert!(vault.asked_accounts()[opened..].iter().all(|a| *a == 1));
    assert!(vault.files(2) == other, "a file of account 2 changed");
}

#[test]
fn inv_7_a_failure_of_a_set_shows_nothing() {
    let vault = with_mail(1);
    for (method, more, kind) in [
        (
            "EncryptedEmail/set",
            r#","update":{"secret":{}}"#,
            "invalidArguments",
        ),
        (
            "EncryptedEmail/set",
            r#","ifInState":"s77""#,
            "stateMismatch",
        ),
        (
            "Mailbox/set",
            r#","destroy":["secret"]"#,
            "invalidArguments",
        ),
    ] {
        assert_eq!(vault.call(1, method, more), error(kind), "{method} {more}");
    }
    assert_eq!(ids(&vault, "{}"), r#"["e1"]"#);
}
