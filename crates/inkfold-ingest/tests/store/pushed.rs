//! The push handles get past the insert to the sink, and to nothing else (card T26c2a; SCR-077, decision 3(a)).

use std::fs;
use std::sync::Arc;

use inkfold_ingest::{Outcome, Why};
use inkfold_store::{AccountUuid, LeaseError, PushHandles, PushSink, database_path};

use crate::vault::*;

const DEVICE_1: [u8; 16] = [0x11; 16];
const DEVICE_2: [u8; 16] = [0x22; 16];

/// A and B, each with a handle of its own.
fn vault_with_handles() -> (Data, Vault) {
    let data = Data::new();
    let vault = Vault::open(&data);
    for a in [A, B] {
        vault.account(&data, a, ROOM);
    }
    let both = [DEVICE_1, DEVICE_2];
    vault.set_push(A, DEVICE_1, 0xc1, &both);
    vault.set_push(A, DEVICE_2, 0xc2, &both);
    vault.set_push(B, DEVICE_1, 0xc3, &both);
    (data, vault)
}

fn of_a() -> Call {
    (A, vec![(DEVICE_1, [0xc1; 32]), (DEVICE_2, [0xc2; 32])])
}

#[test]
fn a_message_for_the_inbox_gives_its_accounts_handles_once() {
    let (_data, vault) = vault_with_handles();
    assert_eq!(
        Record::new(D, A, b"body").store(&vault.ingest),
        Outcome::Stored
    );
    assert_eq!(vault.pushed(), [of_a()]);
}

#[test]
fn a_message_for_junk_calls_once_with_no_handle() {
    let (_data, vault) = vault_with_handles();
    let mut record = Record::new(D, A, b"body");
    record.mailbox = 1;
    assert_eq!(record.store(&vault.ingest), Outcome::Stored);
    assert_eq!(vault.pushed(), [(A, vec![])]);
}

#[test]
fn a_repeat_does_not_call() {
    let (data, vault) = vault_with_handles();
    let record = Record::new(D, A, b"body");
    assert_eq!(record.store(&vault.ingest), Outcome::Stored);
    assert_eq!(vault.pushed(), [of_a()]);
    assert_eq!(record.store(&vault.ingest), Outcome::Stored);
    assert_eq!(vault.pushed(), []);
    drop(vault);
    let vault = Vault::open(&data);
    assert_eq!(record.store(&vault.ingest), Outcome::Stored);
    assert_eq!(vault.pushed(), []);
}

/// The results that a test can make. The others carry no list either: only `Committed` does.
#[test]
fn a_record_that_is_not_stored_does_not_call() {
    let (data, vault) = vault_with_handles();
    let record = Record::new(D, A, &[7; 100]);
    let refused = |why: Why, ended: Outcome| {
        assert_eq!(ended, Outcome::Refused(why));
        assert_eq!(vault.pushed(), [], "{why:?}");
    };

    let unknown = Record::new(D, D, b"body").store(&vault.ingest);
    refused(Why::NoSuchAccount, unknown);

    let bare = [0xe0; 16];
    vault.create(&data, bare, ROOM);
    refused(
        Why::NotReady,
        Record::new(D, bare, b"body").store(&vault.ingest),
    );

    let old = [0xf0; 16];
    fs::create_dir_all(data.account(old)).unwrap();
    drop(inkfold_tenancy::create_database(&database_path(&data.0, AccountUuid(old))).unwrap());
    let ended = Record::new(D, old, b"body").store(&vault.ingest);
    assert_eq!(ended, Outcome::NotMigrated);
    assert_eq!(vault.pushed(), []);

    let small = [0x0c; 16];
    vault.account(&data, small, 1);
    let ended = Record::new(D, small, b"body").store(&vault.ingest);
    refused(Why::MailboxFull, ended);

    vault.next_reader(LeaseError::Busy);
    refused(Why::TryAgain, record.store(&vault.ingest));
    vault.next_writer(Fault::Answer(LeaseError::NoSpace));
    refused(Why::VaultFull, record.store(&vault.ingest));
    vault.next_writer(Fault::DeleteTheBlob);
    refused(Why::TryAgain, record.store(&vault.ingest));
    refused(
        Why::TryAgain,
        record.take(&vault.ingest, &mut &record.seipd[..99]),
    );
    refused(
        Why::TryAgain,
        record.arrive(&vault.ingest, record.len() - 1).unwrap(),
    );

    assert_eq!(record.store(&vault.ingest), Outcome::Stored);
    assert_eq!(vault.pushed(), [of_a()]);
}

#[test]
fn an_insert_that_fails_does_not_call() {
    let (_data, vault) = vault_with_handles();
    let ended = Record::new(D, A, b"body").store(&vault.ingest_without_random());
    assert_eq!(ended, Outcome::Refused(Why::Failure));
    assert_eq!(vault.pushed(), []);
}

#[test]
fn inv_11_a_delivery_to_one_account_gives_no_handle_of_another() {
    let (_data, vault) = vault_with_handles();
    assert_eq!(
        Record::new(D, B, b"body").store(&vault.ingest),
        Outcome::Stored
    );
    assert_eq!(vault.pushed(), [(B, vec![(DEVICE_1, [0xc3; 32])])]);
    assert_eq!(
        Record::new(D, A, b"body").store(&vault.ingest),
        Outcome::Stored
    );
    assert_eq!(vault.pushed(), [of_a()]);
}

/// A sink that breaks its promise.
struct Panics;

impl PushSink for Panics {
    fn committed(&self, _: AccountUuid, _: PushHandles) {
        panic!("the sink");
    }
}

/// What the code does then, not what it should: the message is committed, the edge gets `Failure` and sends it again,
/// and the repeat is `Stored` without a call. No mail is lost; that push is.
#[test]
fn a_sink_that_panics_costs_one_answer_and_the_push_and_no_mail() {
    let (_data, vault) = vault_with_handles();
    let record = Record::new(D, A, b"body");
    let panics = vault.ingest_with(Arc::new(Panics));
    let failure = Outcome::Refused(Why::Failure);
    assert_eq!(record.arrive(&panics, record.len()), Ok(failure));
    assert_eq!(vault.messages(A), [1]);
    assert_eq!(record.arrive(&panics, record.len()), Ok(Outcome::Stored));
    assert_eq!(vault.messages(A), [1]);
}

/// The answer to the edge is all that this crate says of a delivery: it has no logger (`xtask/layers.txt`), and
/// [`inkfold_ingest::Ingest`] has no `Debug`, which its example holds.
#[test]
fn inv_7_the_answer_after_a_delivery_with_handles_holds_none() {
    let (_data, vault) = vault_with_handles();
    let ended = Record::new(D, A, b"body").arrive(&vault.ingest, 13 + 4);
    assert_eq!(format!("{ended:?}"), "Ok(Stored)");
    assert_eq!(vault.pushed(), [of_a()]);
}
