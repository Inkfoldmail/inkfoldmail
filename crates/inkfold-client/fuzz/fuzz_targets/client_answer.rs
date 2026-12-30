//! What a server answers, read by the client: the Session, and the answers of a request with a `/get`, a `/changes`
//! and a `/set`.

#![no_main]

use inkfold_client::{ApiRequest, Fetch, IfInState, MailboxChanges, SessionObject};
use inkfold_wire::{Budget, ChangesArgs, EmailSet, MailboxProperty, read};
use libfuzzer_sys::fuzz_target;

const ARGUMENTS: &str = r#"{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","sinceState":"s0"}"#;
const SET: &str = r#"{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f"}"#;

fn argument<T: serde::de::DeserializeOwned>(json: &str) -> Option<T> {
    let mut budget = Budget {
        bytes: 256,
        items: 8,
        depth: 2,
    };
    read(json.as_bytes(), &mut budget).ok()
}

fuzz_target!(|data: &[u8]| {
    drop(SessionObject::read(data, "https://vault.example.org"));

    let changes: Option<ChangesArgs> = argument(ARGUMENTS);
    let set: Option<EmailSet> = argument(SET);
    let (Some(changes), Some(set)) = (changes, set) else {
        unreachable!("our own arguments");
    };
    let mut request = ApiRequest::default();
    let get = request.add(Fetch {
        account_id: changes.account_id,
        ids: None,
        properties: vec![MailboxProperty::Role],
    });
    let state = changes.since_state;
    let changed = request.add(MailboxChanges(changes));
    let written = request.add(IfInState { set, state });
    let (Ok(get), Ok(changed), Ok(written)) = (get, changed, written) else {
        unreachable!("our own request");
    };
    let Ok(mut answers) = request.read_answer(data) else {
        return;
    };
    drop(answers.take(&get));
    drop(answers.take(&changed));
    drop(answers.take(&written));
});
