//! A message's blob by its id (card T16c6), on real files and on both sources.

use super::submission::{new, set};
use super::*;
use crate::CreateAccount;

/// What `blob` answers, read to the end. The length is checked against the bytes.
fn open(store: &AccountStore, a: AccountUuid, id: BlobId) -> Result<Vec<u8>, StoreError> {
    let (length, mut body) = store.blob(a, id)?;
    let mut bytes = Vec::new();
    body.read_to_end(&mut bytes).unwrap();
    assert_eq!(length, bytes.len() as u64);
    Ok(bytes)
}

/// Delivers a message whose blob is `[n; 16]`.
fn deliver(store: &AccountStore, to: AccountUuid, n: u8, mut body: &[u8]) -> BlobId {
    let mail = Mail {
        to,
        ..mail(n, body)
    };
    let sent = mail.send_as(store, &mut body, &|| Some([n; 16]));
    assert_eq!(sent, Inserted::Committed);
    BlobId([n; 16])
}

#[test]
fn a_blob_of_a_message_comes_with_its_length() {
    on_both(|data, source| {
        let store = data.on(source);
        for (n, size) in [(1, 0), (2, 1), (3, 70_000)] {
            let body = vec![n; size];
            let blob = deliver(&store, ALICE, n, &body);
            assert_eq!(open(&store, ALICE, blob), Ok(body));
        }
    });
}

#[test]
fn inv_11_only_a_blob_of_an_own_message_opens() {
    on_both(|data, source| {
        let store = Arc::new(data.on(source));
        fs::create_dir_all(database_path(&data.0, BOB).parent().unwrap()).unwrap();
        let create = CreateAccount::made_by_vault_core(Arc::clone(&store));
        assert_eq!(create.create(BOB, 1_000_000), Created::Made);
        store.add_mailbox(BOB, Role::Inbox, b"x").unwrap();
        // The same id in both, and one that only Bob has.
        deliver(&store, ALICE, 1, b"of alice");
        deliver(&store, BOB, 1, b"of bob, longer");
        let bobs = deliver(&store, BOB, 2, b"only bob");
        let mut budget = Budget::new(9);
        for n in [3, 4] {
            let added = store.add_upload(
                ALICE,
                BlobId([n; 16]),
                &mut &b"up"[..],
                &mut budget,
                i64::MAX,
            );
            added.unwrap();
        }
        assert_eq!(set(&store, &[new(4)], &[]).unwrap().0, [Ok("queued")]);

        let shared = BlobId([1; 16]);
        assert_eq!(open(&store, ALICE, shared), Ok(b"of alice".to_vec()));
        assert_eq!(open(&store, BOB, shared), Ok(b"of bob, longer".to_vec()));
        assert_eq!(open(&store, BOB, bobs), Ok(b"only bob".to_vec()));
        // Unknown, an upload, a submission's, another account's.
        for blob in [BlobId([9; 16]), BlobId([3; 16]), BlobId([4; 16]), bobs] {
            assert_eq!(open(&store, ALICE, blob), Err(StoreError::NoSuchBlob));
        }
    });
}

#[test]
fn a_lost_file_is_no_missing_blob() {
    on_both(|data, source| {
        let store = data.on(source);
        let blob = deliver(&store, ALICE, 1, b"body");
        fs::remove_file(AccountPaths::new(&data.0, ALICE).blob(blob).file).unwrap();
        let lost = StoreError::Disk(ErrorKind::NotFound);
        assert_eq!(open(&store, ALICE, blob), Err(lost));
        // `body` answers as before.
        assert_eq!(store.body(ALICE, 1).err(), Some(StoreError::NoSuchBlob));
    });
}

/// `KeepsOpen` has one reader for the account, so a lease that lives as long as the reader makes the second
/// call busy there.
#[test]
fn no_connection_is_held_while_the_blob_is_read() {
    on_both(|data, source| {
        let store = data.on(source);
        let blob = deliver(&store, ALICE, 1, b"body");
        let open = store.blob(ALICE, blob).unwrap();
        assert!(store.usage(ALICE).is_ok());
        drop(open);
    });
}

#[test]
fn the_reader_goes_to_another_thread() {
    on_both(|data, source| {
        let store = data.on(source);
        let blob = deliver(&store, ALICE, 1, b"body");
        let (_, mut body) = store.blob(ALICE, blob).unwrap();
        let read = thread::spawn(move || {
            let mut bytes = Vec::new();
            body.read_to_end(&mut bytes).unwrap();
            bytes
        });
        assert_eq!(read.join().unwrap(), b"body");
    });
}

#[test]
fn an_open_blob_outlives_its_name() {
    on_both(|data, source| {
        let store = data.on(source);
        let body: Vec<u8> = (0..=u8::MAX).cycle().take(200_000).collect();
        let blob = deliver(&store, ALICE, 1, &body);
        let (_, mut open) = store.blob(ALICE, blob).unwrap();
        let mut bytes = vec![0; body.len() / 2];
        open.read_exact(&mut bytes).unwrap();
        fs::remove_file(AccountPaths::new(&data.0, ALICE).blob(blob).file).unwrap();
        open.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, body);
    });
}
