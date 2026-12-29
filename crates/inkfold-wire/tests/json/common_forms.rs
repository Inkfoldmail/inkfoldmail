//! The arguments and answers of `/get` and `/changes` (SCR-061, 1.3 and 1.4). The texts are its examples,
//! without white space; the objects in them are types of this file.

use inkfold_wire::{
    AccountId, AnyId, Changes, ChangesArgs, EmailId, Get, GetAnswer, GetAnswerWithState, Given,
    MailboxId, Singleton,
};
use serde::{Deserialize, Serialize};

use crate::support::{assert_object_only, assert_refused, assert_same_text, read_as};

const ACCOUNT: AccountId = AccountId([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);

/// `{"accountId":"…"` and the rest.
fn of(rest: &str) -> String {
    format!(r#"{{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f"{rest}}}"#)
}

fn assert_all_refused<T: serde::de::DeserializeOwned>(rests: &[&str]) {
    for rest in rests {
        assert_refused::<T>(&[&of(rest)]);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    id: Singleton,
    used: u32,
}

type Listed = Get<Vec<EmailId>, String>;
type All = Get<Option<Vec<AnyId>>, String>;

#[test]
fn a_get_names_its_ids() {
    for rest in [
        r#","ids":["e7Q"],"properties":["blobId","envelope"]"#,
        r#","ids":["e7Q","e7Q"],"properties":[]"#,
        r#","ids":[],"properties":null"#,
        r#","ids":["e7Q"]"#,
    ] {
        assert_same_text::<Listed>(&of(rest));
        assert_same_text::<Get<Option<Vec<EmailId>>, String>>(&of(rest));
    }
    let read = read_as::<Listed>(of(r#","ids":["e7Q"],"properties":null"#)).unwrap();
    assert_eq!(read.account_id, ACCOUNT);
    assert_eq!(read.ids, [EmailId::try_from(250).unwrap()]);
    assert_eq!(read.properties, Given::Null);
}

#[test]
fn a_get_takes_null_for_its_ids_only_where_the_type_says_so() {
    for rest in [r#","ids":null"#, r#","ids":null,"properties":["used"]"#] {
        assert_same_text::<All>(&of(rest));
        assert_refused::<Listed>(&[&of(rest)]);
    }
}

#[test]
fn a_get_without_ids_or_with_anything_else_is_refused() {
    let rests = [
        "",
        r#","properties":null"#,
        r##","#ids":{"resultOf":"c0","name":"a","path":"/ids"}"##,
        r##","ids":[],"#ids":{"resultOf":"c0","name":"a","path":"/ids"}"##,
        r#","ids":[],"state":"s1""#,
        r#","ids":{}"#,
        r#","ids":"e1""#,
        r#","ids":[null]"#,
        r##","ids":["#k1"]"##,
        r#","ids":[],"properties":"id""#,
        r#","ids":[],"properties":[null]"#,
    ];
    assert_all_refused::<Listed>(&rests);
    assert_all_refused::<All>(&rests);
    assert_refused::<Listed>(&[r#"{"ids":[]}"#, r#"{"accountId":null,"ids":[]}"#]);
    let value = Listed {
        account_id: ACCOUNT,
        ids: Vec::new(),
        properties: Given::Absent,
    };
    let array = r#"["00010203-0405-0607-0809-0a0b0c0d0e0f",[]]"#;
    assert_object_only(&value, &of(r#","ids":[]"#), &[array]);
}

/// Another id than `singleton` is `notFound`, and one that is no `Id` at all is refused.
#[test]
fn the_id_asked_for_may_be_any_id() {
    assert_same_text::<All>(&of(r#","ids":["singleton","m1"]"#));
    assert_all_refused::<All>(&[r#","ids":["a b"]"#, r#","ids":[""]"#]);
}

const WITHOUT: &str = r#","list":[{"id":"singleton","used":67109478}],"notFound":["m1"]"#;
const WITH: &str = r#","state":"s2","list":[{"id":"singleton","used":0}],"notFound":[]"#;

#[test]
fn an_answer_to_get_has_a_state_or_has_none() {
    type Without = GetAnswer<Stored, AnyId>;
    type With = GetAnswerWithState<Stored, AnyId>;
    assert_same_text::<Without>(&of(WITHOUT));
    assert_same_text::<With>(&of(WITH));
    assert_all_refused::<Without>(&[WITH]);
    assert_all_refused::<With>(&[WITHOUT]);

    for rest in [
        r#","list":[]"#,
        r#","notFound":[]"#,
        r#","list":null,"notFound":[]"#,
        r#","list":[],"notFound":null"#,
        r#","list":[["singleton",1]],"notFound":[]"#,
        r#","list":[],"notFound":[],"more":1"#,
    ] {
        assert_all_refused::<Without>(&[rest]);
        assert_all_refused::<With>(&[&format!(r#","state":"s2"{rest}"#)]);
    }
    assert_all_refused::<With>(&[r#","state":null,"list":[],"notFound":[]"#]);
    assert_refused::<Without>(&[r#"["00010203-0405-0607-0809-0a0b0c0d0e0f",[],[]]"#]);
    assert_refused::<With>(&[r#"["00010203-0405-0607-0809-0a0b0c0d0e0f","s2",[],[]]"#]);
}

#[test]
fn the_arguments_of_changes_have_a_state_and_perhaps_a_most() {
    for rest in [
        r#","sinceState":"s0""#,
        r#","sinceState":"s4K0","maxChanges":100"#,
        r#","sinceState":"s4K0","maxChanges":null"#,
        r#","sinceState":"s4K0","maxChanges":1"#,
        r#","sinceState":"s4K0","maxChanges":9007199254740991"#,
    ] {
        assert_same_text::<ChangesArgs>(&of(rest));
    }
    assert_all_refused::<ChangesArgs>(&[
        "",
        r#","maxChanges":1"#,
        r#","sinceState":null"#,
        r#","sinceState":"4K0""#,
        r#","sinceState":"s0","maxChanges":0"#,
        r#","sinceState":"s0","maxChanges":-1"#,
        r#","sinceState":"s0","maxChanges":1.0"#,
        r#","sinceState":"s0","maxChanges":9007199254740992"#,
        r##","sinceState":"s0","#maxChanges":1"##,
    ]);
    assert_refused::<ChangesArgs>(&[r#"["00010203-0405-0607-0809-0a0b0c0d0e0f","s0",1]"#]);
}

#[test]
fn an_answer_to_changes_has_all_of_its_members() {
    let mailbox = r#","oldState":"s0","newState":"s2","hasMoreChanges":false,"created":["m1","m2"],"updated":[],"destroyed":[]"#;
    let email = r#","oldState":"s4K0","newState":"s4K2","hasMoreChanges":true,"created":[],"updated":["e7Q"],"destroyed":["e9"]"#;
    assert_same_text::<Changes<MailboxId>>(&of(mailbox));
    assert_same_text::<Changes<EmailId>>(&of(email));
    assert_all_refused::<Changes<EmailId>>(&[mailbox]);

    let read = read_as::<Changes<EmailId>>(of(email)).unwrap();
    assert_eq!(read.old_state.get(), 4736);
    assert_eq!(read.new_state.get(), 4738);
    assert_eq!(read.updated, [EmailId::try_from(250).unwrap()]);
    assert_eq!(read.destroyed, [EmailId::try_from(9).unwrap()]);

    for (member, null) in [
        (r#","oldState":"s0""#, r#","oldState":null"#),
        (r#","newState":"s2""#, r#","newState":null"#),
        (r#","hasMoreChanges":false"#, r#","hasMoreChanges":null"#),
        (r#","created":["m1","m2"]"#, r#","created":null"#),
        (r#","updated":[]"#, r#","updated":null"#),
        (r#","destroyed":[]"#, r#","destroyed":null"#),
    ] {
        for other in ["", null] {
            assert_all_refused::<Changes<MailboxId>>(&[&mailbox.replace(member, other)]);
        }
    }
    assert_all_refused::<Changes<MailboxId>>(&[&format!(r#"{mailbox},"updatedProperties":null"#)]);
}
