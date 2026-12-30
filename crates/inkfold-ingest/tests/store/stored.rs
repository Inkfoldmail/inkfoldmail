use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use inkfold_ingest::{Outcome, Why};

use crate::vault::*;

const MIB: usize = 1 << 20;

/// The same record again and again: at once, with another body, after a new start, and from many threads.
#[track_caller]
fn stored_once(previews: usize) {
    let data = Data::new();
    let vault = Vault::open(&data);
    vault.account(&data, A, ROOM);
    let mut record = Record::new(D, A, &vec![7; 100_000]);
    record.previews = previews;
    let mut other = record.clone();
    other.seipd = vec![8; 50_000];
    let check = |vault: &Vault| {
        assert_eq!(vault.messages(A), [1]);
        // `previews` are not stored and not charged.
        assert_eq!(vault.used(A), 100_000 + SMALL);
        assert_eq!(vault.body(A, 1), record.seipd);
    };

    for again in [&record, &record, &other] {
        let ended = again.arrive(&vault.ingest, again.len());
        assert_eq!(ended, Ok(Outcome::Stored));
        check(&vault);
    }

    drop(vault);
    let vault = Vault::open(&data);
    for again in [&record, &other] {
        let ended = again.arrive(&vault.ingest, again.len());
        assert_eq!(ended, Ok(Outcome::Stored));
        check(&vault);
    }
}

#[test]
fn fr_2_a_record_without_previews_is_stored_once() {
    stored_once(0);
}

#[test]
fn fr_2_a_record_with_previews_is_stored_once_and_charged_the_same() {
    stored_once(MIB);
}

#[test]
fn fr_2_a_new_record_from_many_threads_is_stored_once() {
    let data = Data::new();
    let vault = Vault::open(&data);
    vault.account(&data, A, ROOM);
    for round in 1..=10 {
        let record = Record::new([round; 16], A, &[round; 10_000]);
        thread::scope(|scope| {
            let calls: Vec<_> = (0..8)
                .map(|_| scope.spawn(|| record.store(&vault.ingest)))
                .collect();
            for call in calls {
                assert_eq!(call.join().unwrap(), Outcome::Stored);
            }
        });
        assert_eq!(vault.messages(A).len(), usize::from(round));
        assert_eq!(vault.used(A), i64::from(round) * (10_000 + SMALL));
    }
}

#[test]
fn fr_2_one_delivery_id_in_two_accounts_is_two_messages() {
    let data = Data::new();
    let vault = Vault::open(&data);
    for (account, body) in [(A, b"for a"), (B, b"for b")] {
        vault.account(&data, account, ROOM);
        let record = Record::new(D, account, body);
        assert_eq!(record.store(&vault.ingest), Outcome::Stored);
    }
    assert_eq!(
        (vault.messages(A), vault.body(A, 1)),
        (vec![1], b"for a".to_vec())
    );
    assert_eq!(
        (vault.messages(B), vault.body(B, 1)),
        (vec![1], b"for b".to_vec())
    );
}

#[test]
fn a_known_record_is_stored_without_its_body_and_also_in_a_full_mailbox() {
    let data = Data::new();
    let vault = Vault::open(&data);
    // Room for exactly one.
    vault.account(&data, A, 4 + SMALL);
    let record = Record::new(D, A, b"body");
    assert_eq!(record.store(&vault.ingest), Outcome::Stored);

    let new = Record::new([1; 16], A, b"b");
    let full = Outcome::Refused(Why::MailboxFull);
    assert_eq!(new.take(&vault.ingest, &mut Unread), full);
    assert_eq!(record.take(&vault.ingest, &mut Unread), Outcome::Stored);
    assert_eq!(vault.messages(A), [1]);
}

#[test]
fn the_row_has_the_values_of_the_record() {
    let hour = || {
        let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        i64::try_from(since.as_secs() / 3600).unwrap()
    };
    // Mailbox 0 is Inbox, which has the id 1 here; 1 is Junk, with the id 2.
    for (mailbox, id) in [(0, 1), (1, 2)] {
        let data = Data::new();
        let vault = Vault::open(&data);
        vault.account(&data, A, ROOM);
        let mut record = Record::new(D, A, b"seipd");
        record.mailbox = mailbox;
        let before = hour();
        assert_eq!(record.store(&vault.ingest), Outcome::Stored);

        let row = vault.handle(A).message(1).ok().unwrap();
        assert_eq!(row.pkesk.as_deref(), Some(&b"pkesk"[..]));
        assert_eq!(row.envelope, b"envelope");
        assert_eq!(row.routing, record.routing());
        assert_eq!(row.edge_sig[..32], [0x55; 32]);
        assert_eq!(row.edge_sig[32..], [0x66; 32]);
        assert_eq!(row.seal_epoch, 0x0102_0304);
        assert_eq!(row.received_hour, 0x0007_8a20);
        assert_eq!(row.size_bucket, 2);
        assert_eq!(row.size_bytes, 5 + SMALL);
        assert_eq!(row.mailboxes, [id]);
        assert_eq!(vault.body(A, 1), b"seipd");
        assert!((before..=hour()).contains(&vault.remembered_at(A)));
    }
}

#[test]
fn inv_11_a_record_for_one_account_leaves_every_file_of_another() {
    let data = Data::new();
    let vault = Vault::open(&data);
    vault.account(&data, A, ROOM);
    vault.account(&data, B, ROOM);
    let of_b = Record::new([1; 16], B, b"of b");
    assert_eq!(of_b.store(&vault.ingest), Outcome::Stored);

    let before = tree(&data.account(B));
    let mut record = Record::new(D, A, b"of a");
    assert_eq!(record.store(&vault.ingest), Outcome::Stored);
    record.delivery_id = [2; 16];
    record.inner_account = B;
    let refused = record.arrive(&vault.ingest, record.len());
    assert_eq!(refused, Err(Why::BadRecord));
    assert!(tree(&data.account(B)) == before, "a file of B changed");
    assert_eq!(vault.messages(A), [1]);
}
