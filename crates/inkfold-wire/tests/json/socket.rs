//! The messages of the WebSocket (SCR-053, decision 6; SCR-060, decision 9).

use std::fmt::Debug;
use std::marker::PhantomData;

use inkfold_wire::{
    AccountId, ClientMessage, Error, PushDisable, PushEnable, State, StateChange, write,
};
use proptest::collection::vec;
use proptest::option;
use proptest::prelude::*;

use crate::support::{assert_object_only, assert_refused, assert_same_text, read_as};

const ID: AccountId = AccountId([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);

/// The examples as they stand in the two requests.
const ENABLE: &str = r#"{"@type":"WebSocketPushEnable","dataTypes":["Mailbox","EncryptedEmail"]}"#;
const DISABLE: &str = r#"{"@type":"WebSocketPushDisable"}"#;
const CHANGE: &str = r#"{"@type":"StateChange","changed":{"00010203-0405-0607-0809-0a0b0c0d0e0f":{"Mailbox":"s91","EncryptedEmail":"s4K2"}}}"#;

fn enable(names: &[&str]) -> ClientMessage {
    ClientMessage::Enable(PushEnable {
        data_types: Some(names.iter().map(|&name| name.to_owned()).collect()),
    })
}

fn change(
    account: AccountId,
    mailbox: Option<i64>,
    email: Option<i64>,
) -> Result<Option<StateChange>, Error> {
    let state = |number: Option<i64>| number.map(State::try_from).transpose();
    Ok(StateChange::new(account, state(mailbox)?, state(email)?))
}

/// `ClientMessage` has no `Debug`, so no `assert_eq`.
fn assert_message(text: &str, message: &ClientMessage) {
    assert!(
        read_as::<ClientMessage>(text).as_ref() == Ok(message),
        "{text}"
    );
    assert_eq!(write(message).as_deref(), Ok(text.as_bytes()));
}

#[test]
fn the_examples_come_back_byte_for_byte() {
    assert_message(ENABLE, &enable(&["Mailbox", "EncryptedEmail"]));
    assert_message(DISABLE, &ClientMessage::Disable(PushDisable));

    let change = change(ID, Some(289), Some(4738)).unwrap().unwrap();
    assert_eq!(read_as(CHANGE), Ok(change));
    assert_eq!(write(&change).as_deref(), Ok(CHANGE.as_bytes()));
    assert_eq!(
        (
            change.account(),
            change.mailbox().map(State::get),
            change.email().map(State::get)
        ),
        (ID, Some(289), Some(4738))
    );
}

#[test]
fn an_enable_takes_null_and_any_names() {
    assert_message(
        r#"{"@type":"WebSocketPushEnable","dataTypes":null}"#,
        &ClientMessage::Enable(PushEnable { data_types: None }),
    );
    assert_message(
        r#"{"@type":"WebSocketPushEnable","dataTypes":[]}"#,
        &enable(&[]),
    );
    assert_message(
        r#"{"@type":"WebSocketPushEnable","dataTypes":["Email","","Mailbox","Mailbox"]}"#,
        &enable(&["Email", "", "Mailbox", "Mailbox"]),
    );
}

#[test]
fn every_other_message_of_a_client_is_refused() {
    assert_refused::<ClientMessage>(&[
        // An enable without its list, or with something else in its place.
        r#"{"@type":"WebSocketPushEnable"}"#,
        r#"{"@type":"WebSocketPushEnable","dataTypes":[1]}"#,
        r#"{"@type":"WebSocketPushEnable","dataTypes":[null]}"#,
        r#"{"@type":"WebSocketPushEnable","dataTypes":"Mailbox"}"#,
        r#"{"@type":"WebSocketPushEnable","dataTypes":{}}"#,
        // A disable has no other member.
        r#"{"@type":"WebSocketPushDisable","dataTypes":["Mailbox"]}"#,
        r#"{"@type":"WebSocketPushDisable","dataTypes":[]}"#,
        r#"{"@type":"WebSocketPushDisable","dataTypes":null}"#,
        // `pushState`, which the vault never gives.
        r#"{"@type":"WebSocketPushEnable","dataTypes":null,"pushState":"aaa"}"#,
        r#"{"@type":"WebSocketPushDisable","pushState":"aaa"}"#,
        // The request of RFC 8887, 4.4.
        r#"{"@type":"Request","id":"R1","using":["urn:ietf:params:jmap:core"],"methodCalls":[["Core/echo",{"hello":true,"high":5},"b3ff"]]}"#,
        // `@type`.
        r#"{"@type":"Request","dataTypes":null}"#,
        r#"{"@type":"StateChange"}"#,
        r#"{"@type":"websocketpushdisable"}"#,
        r#"{"@type":"WebSocketPushDisable "}"#,
        r#"{"@type":""}"#,
        r#"{"@type":null}"#,
        r#"{"type":"WebSocketPushDisable"}"#,
        r#"{"dataTypes":null}"#,
        "{}",
        r#"{"@type":{"WebSocketPushEnable":null},"dataTypes":null}"#,
        r#"{"@type":{"WebSocketPushDisable":null}}"#,
        r#"{"WebSocketPushEnable":null}"#,
        r#"{"WebSocketPushEnable":{"dataTypes":null}}"#,
        // An array for the object.
        r#"["WebSocketPushEnable",["Mailbox"]]"#,
        r#"["WebSocketPushDisable"]"#,
        "[]",
        r#""WebSocketPushDisable""#,
        "null",
    ]);
}

#[test]
fn a_member_given_twice_is_refused() {
    for text in [
        r#"{"@type":"WebSocketPushDisable","@type":"WebSocketPushDisable"}"#,
        r#"{"@type":"WebSocketPushEnable","dataTypes":null,"dataTypes":null}"#,
    ] {
        assert!(
            read_as::<ClientMessage>(text) == Err(Error::DuplicateKey),
            "{text}"
        );
    }
    for text in [
        CHANGE.replace(r#""changed""#, r#""@type":"StateChange","changed""#),
        CHANGE.replace(r#""EncryptedEmail""#, r#""Mailbox""#),
    ] {
        assert_eq!(
            read_as::<StateChange>(&text),
            Err(Error::DuplicateKey),
            "{text}"
        );
    }
}

#[test]
fn a_state_change_has_one_type_or_both() {
    for text in [
        r#"{"@type":"StateChange","changed":{"00010203-0405-0607-0809-0a0b0c0d0e0f":{"Mailbox":"s0"}}}"#,
        r#"{"@type":"StateChange","changed":{"00010203-0405-0607-0809-0a0b0c0d0e0f":{"EncryptedEmail":"s7VVVVVVVVVVVV"}}}"#,
    ] {
        assert_same_text::<StateChange>(text);
    }
    assert_eq!(StateChange::new(ID, None, None), None);
}

#[test]
fn every_other_state_change_is_refused() {
    const ONE: &str = r#""00010203-0405-0607-0809-0a0b0c0d0e0f":{"Mailbox":"s91"}"#;
    let changed = |changed: &str| format!(r#"{{"@type":"StateChange","changed":{changed}}}"#);
    let states = |states: &str| {
        changed(&format!(
            "{{{}}}",
            ONE.replace(r#"{"Mailbox":"s91"}"#, states)
        ))
    };
    let kind = |kind: &str| format!(r#"{{{kind}"changed":{{{ONE}}}}}"#);

    // What the cases below are made of is right.
    assert_same_text::<StateChange>(&changed(&format!("{{{ONE}}}")));
    assert_same_text::<StateChange>(&states(r#"{"EncryptedEmail":"s91"}"#));
    assert_same_text::<StateChange>(&kind(r#""@type":"StateChange","#));

    for text in [
        // No account, two, and one that is none.
        changed("{}"),
        changed(&format!(
            r#"{{{ONE},"00010203-0405-0607-0809-0a0b0c0d0e10":{{"Mailbox":"s91"}}}}"#
        )),
        changed(r#"{"a1":{"Mailbox":"s91"}}"#),
        changed("null"),
        r#"{"@type":"StateChange"}"#.to_owned(),
        // The types.
        states("{}"),
        states("null"),
        states(r#"{"Mailbox":null}"#),
        states(r#"{"Mailbox":"s91","EncryptedEmail":null}"#),
        states(r#"{"Mailbox":null,"EncryptedEmail":"s91"}"#),
        states(r#"{"Email":"s91"}"#),
        states(r#"{"Mailbox":"s91","Email":"s91"}"#),
        states(r#"{"Mailbox":"e1"}"#),
        // `pushState`.
        kind(r#""@type":"StateChange","pushState":"bbb","#),
        // `@type`.
        kind(""),
        kind(r#""@type":"Response","#),
        kind(r#""@type":null,"#),
        kind(r#""@type":{"StateChange":null},"#),
    ] {
        assert_refused::<StateChange>(&[&text]);
    }
}

#[test]
fn a_state_change_is_no_array() {
    assert_object_only(
        &change(ID, Some(289), Some(4738)).unwrap().unwrap(),
        CHANGE,
        &[
            r#"["StateChange",{"00010203-0405-0607-0809-0a0b0c0d0e0f":{"Mailbox":"s91","EncryptedEmail":"s4K2"}}]"#,
            r#"{"@type":"StateChange","changed":{"00010203-0405-0607-0809-0a0b0c0d0e0f":["s91","s4K2"]}}"#,
            r#"{"@type":"StateChange","changed":[["00010203-0405-0607-0809-0a0b0c0d0e0f",{"Mailbox":"s91"}]]}"#,
            "[]",
        ],
    );
}

#[test]
fn inv_7_no_error_shows_a_text_of_the_message() {
    for text in [
        r#"{"@type":"MARKER","dataTypes":null}"#,
        r#"{"@type":["MARKER"]}"#,
        r#"{"@type":"WebSocketPushEnable","dataTypes":"MARKER"}"#,
        r#"{"@type":"WebSocketPushEnable","dataTypes":["MARKER",1]}"#,
        r#"{"@type":"WebSocketPushDisable","dataTypes":["MARKER"]}"#,
        r#"{"@type":"WebSocketPushDisable","MARKER":1}"#,
        r#"{"@type":"WebSocketPushDisable","MARKER":1,"MARKER":1}"#,
        r#"{"@type":"MARKER"#,
    ] {
        let error = read_as::<ClientMessage>(text).err().unwrap();
        assert!(!format!("{error} {error:?}").contains("MARKER"), "{text}");
        let error = read_as::<StateChange>(text).unwrap_err();
        assert!(!format!("{error} {error:?}").contains("MARKER"), "{text}");
    }
    // Plain `serde_json` shows the text of the readers' own refusals, which [`read`](inkfold_wire::read) drops.
    for text in [
        r#"{"@type":"MARKER","dataTypes":null}"#,
        r#"{"@type":"WebSocketPushDisable","dataTypes":["MARKER"]}"#,
    ] {
        let error = serde_json::from_str::<ClientMessage>(text).err().unwrap();
        assert!(!format!("{error} {error:?}").contains("MARKER"), "{text}");
    }
    let error = serde_json::from_str::<StateChange>(r#"{"@type":"MARKER","changed":{}}"#);
    let error = error.unwrap_err();
    assert!(!format!("{error} {error:?}").contains("MARKER"));

    let change = read_as::<StateChange>(CHANGE).unwrap();
    let shown = format!("{change:?}");
    assert!(!shown.contains("0001") && !shown.contains("289"), "{shown}");
}

/// The names in an enable are free text. See the test of the same kind in `session.rs`.
#[test]
fn inv_7_a_message_with_free_text_has_no_debug_text() {
    struct Shown<T>(PhantomData<T>);
    impl<T: Debug> Shown<T> {
        const DEBUG: bool = true;
    }
    trait Otherwise {
        const DEBUG: bool = false;
    }
    impl<T> Otherwise for Shown<T> {}

    let shown = [
        Shown::<PushDisable>::DEBUG,
        Shown::<PushEnable>::DEBUG,
        Shown::<ClientMessage>::DEBUG,
    ];
    assert_eq!(shown, [true, false, false]);
}

proptest! {
    #[test]
    fn what_is_written_is_read_again(
        names in option::of(vec(any::<String>(), 0..5)),
        account in any::<[u8; 16]>(),
        mailbox in option::of(0..=i64::MAX),
        email in option::of(0..=i64::MAX),
    ) {
        let message = ClientMessage::Enable(PushEnable { data_types: names });
        prop_assert!(read_as::<ClientMessage>(write(&message).unwrap()) == Ok(message));

        let change = change(AccountId(account), mailbox, email).unwrap();
        prop_assert_eq!(change.is_none(), mailbox.is_none() && email.is_none());
        if let Some(change) = change {
            prop_assert_eq!(read_as(write(&change).unwrap()), Ok(change));
        }
    }
}
