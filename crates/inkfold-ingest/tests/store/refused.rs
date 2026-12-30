use std::fs;
use std::io::{self, ErrorKind, Read};

use inkfold_ingest::{Outcome, Why};
use inkfold_store::{AccountUuid, LeaseError, database_path};

use crate::vault::*;

fn vault_with_a() -> (Data, Vault) {
    let data = Data::new();
    let vault = Vault::open(&data);
    vault.account(&data, A, ROOM);
    (data, vault)
}

/// The record is stored now, once: the refusal before left nothing that stands in its way.
#[track_caller]
fn stored_now(vault: &Vault, record: &Record) {
    assert_eq!(record.store(&vault.ingest), Outcome::Stored);
    assert_eq!(vault.messages(A), [1]);
    assert_eq!(vault.body(A, 1), record.seipd);
}

#[test]
fn an_unknown_account_is_refused_and_nothing_is_made() {
    let data = Data::new();
    let vault = Vault::open(&data);
    let record = Record::new(D, A, b"body");
    let unknown = Outcome::Refused(Why::NoSuchAccount);

    assert_eq!(record.take(&vault.ingest, &mut Unread), unknown);
    assert!(tree(&data.0).is_empty(), "without a directory");

    fs::create_dir_all(data.account(A)).unwrap();
    let before = tree(&data.0);
    assert_eq!(record.take(&vault.ingest, &mut Unread), unknown);
    assert!(tree(&data.0) == before, "without a database");
}

#[test]
fn an_account_without_the_mailbox_or_the_tables_is_not_ready() {
    let data = Data::new();
    let vault = Vault::open(&data);
    vault.create(&data, A, ROOM);
    let record = Record::new(D, A, b"body");
    let not_ready = Outcome::Refused(Why::NotReady);
    assert_eq!(record.take(&vault.ingest, &mut Unread), not_ready);
    vault.assert_empty(&data, A);

    fs::create_dir_all(data.account(B)).unwrap();
    let empty = inkfold_tenancy::create_database(&database_path(&data.0, AccountUuid(B)));
    drop(empty.unwrap());
    let record = Record::new(D, B, b"body");
    assert_eq!(
        record.take(&vault.ingest, &mut Unread),
        Outcome::NotMigrated
    );
}

#[test]
fn a_blob_that_went_away_before_the_commit_is_not_stored() {
    let (data, vault) = vault_with_a();
    let record = Record::new(D, A, b"body");
    vault.next_writer(Fault::DeleteTheBlob);
    assert_eq!(record.store(&vault.ingest), TRY_AGAIN);
    assert_eq!(vault.blobs_at_the_fault(), 1);
    vault.assert_empty(&data, A);
    stored_now(&vault, &record);
}

#[test]
fn a_full_disk_after_the_blob_was_written_is_vault_full() {
    let (data, vault) = vault_with_a();
    let record = Record::new(D, A, b"body");
    vault.next_writer(Fault::Answer(LeaseError::NoSpace));
    let full = Outcome::Refused(Why::VaultFull);
    assert_eq!(record.store(&vault.ingest), full);
    assert_eq!(vault.blobs_at_the_fault(), 1);
    vault.assert_empty(&data, A);
    stored_now(&vault, &record);
}

#[test]
fn a_busy_account_is_not_tried_twice() {
    let (data, vault) = vault_with_a();
    let record = Record::new(D, A, b"body");
    vault.next_reader(LeaseError::Busy);
    assert_eq!(record.take(&vault.ingest, &mut Unread), TRY_AGAIN);
    vault.next_writer(Fault::Answer(LeaseError::Busy));
    assert_eq!(record.store(&vault.ingest), TRY_AGAIN);
    assert_eq!(vault.blobs_at_the_fault(), 1);
    vault.assert_empty(&data, A);
    stored_now(&vault, &record);
}

/// Gives an error where the bytes before it end.
struct Lost;

impl Read for Lost {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(ErrorKind::ConnectionAborted.into())
    }
}

#[test]
fn a_body_that_is_cut_is_not_stored() {
    let (data, vault) = vault_with_a();
    let record = Record::new(D, A, &vec![7; 100_000]);
    for there in [0, 1, 99_999] {
        let mut ends = &record.seipd[..there];
        assert_eq!(record.take(&vault.ingest, &mut ends), TRY_AGAIN);
        vault.assert_empty(&data, A);
        let mut fails = record.seipd[..there].chain(Lost);
        assert_eq!(record.take(&vault.ingest, &mut fails), TRY_AGAIN);
        vault.assert_empty(&data, A);
    }
    stored_now(&vault, &record);
}

#[test]
fn a_record_whose_link_is_lost_is_not_stored() {
    let (data, vault) = vault_with_a();
    let mut record = Record::new(D, A, &vec![7; 100_000]);
    record.previews = 10;
    // In `envelope`, after it, in `seipd`, after it, and before the last byte.
    for bytes in [12, 13, 14, 100_012, 100_013, 100_022] {
        let ended = record.arrive(&vault.ingest, bytes);
        assert_eq!(ended, Ok(TRY_AGAIN), "{bytes}");
        vault.assert_empty(&data, A);
    }
    let ended = record.arrive(&vault.ingest, record.len());
    assert_eq!(ended, Ok(Outcome::Stored));
    stored_now(&vault, &record);
}
