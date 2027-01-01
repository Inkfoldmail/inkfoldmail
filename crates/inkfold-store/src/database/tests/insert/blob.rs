//! A message's blob by its id (card T16c6), on real files and on both sources.

use std::ops::Deref;
use std::path::Path;

use super::super::super::sources::{KeepsOpen, OneAtATime};
use super::submission::{new, set};
use super::*;
use crate::disk::{Disk, Names, NewFile, OsDisk, Stat};
use crate::{AuthContext, CreateAccount, MessageStore};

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
    assert_eq!(sent, Inserted::Committed(PushHandles::default()));
    BlobId([n; 16])
}

#[test]
fn a_blob_of_a_message_comes_with_its_length() {
    on_both(|data, source| {
        let store = data.on(source);
        for (n, size) in [(1, 0), (2, 1), (3, 70_000)] {
            let body = vec![n; size];
            let blob = deliver(&store, ALICE, n, &body);
            assert_eq!(open(&store, ALICE, blob), Ok(body.clone()));
            let mut bytes = Vec::new();
            let mut read = store.body(ALICE, i64::from(n)).ok().unwrap();
            read.read_to_end(&mut bytes).unwrap();
            assert_eq!(bytes, body);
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
        // Unknown, an upload, a submission's, another account's: also through the handle, the door a caller has.
        let auth = AuthContext::made_by_vault_core(ALICE);
        let handle = store.account(ALICE, &auth).ok().unwrap();
        for blob in [BlobId([9; 16]), BlobId([3; 16]), BlobId([4; 16]), bobs] {
            assert_eq!(open(&store, ALICE, blob), Err(StoreError::NoSuchBlob));
            assert_eq!(handle.blob(blob).err(), Some(StoreError::NoSuchBlob));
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

/// A source that counts the leases that are out.
pub(super) struct Leased<S>(pub(super) S, pub(super) Arc<AtomicUsize>);

struct Out<'a>(Lease<'a>, &'a AtomicUsize);

impl<S: Databases> Databases for Leased<S> {
    fn writer(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        let lease = self.0.writer(a)?;
        self.1.fetch_add(1, Ordering::SeqCst);
        Ok(Lease::new(Out(lease, &self.1)))
    }

    fn reader(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        let lease = self.0.reader(a)?;
        self.1.fetch_add(1, Ordering::SeqCst);
        Ok(Lease::new(Out(lease, &self.1)))
    }
}

impl Deref for Out<'_> {
    type Target = Connection;

    fn deref(&self) -> &Connection {
        &self.0.0
    }
}

impl Drop for Out<'_> {
    fn drop(&mut self) {
        self.1.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The real disk, which notes how many leases are out each time a file is opened.
pub(super) struct Looks {
    pub(super) out: Arc<AtomicUsize>,
    pub(super) seen: Arc<Mutex<Vec<usize>>>,
}

impl Disk for Looks {
    fn open(&self, file: &Path) -> io::Result<(u64, Box<dyn Read + Send>)> {
        let out = self.out.load(Ordering::SeqCst);
        self.seen.lock().unwrap().push(out);
        OsDisk.open(file)
    }

    fn stat(&self, path: &Path) -> io::Result<Stat> {
        OsDisk.stat(path)
    }

    // A download calls none of these.
    fn make_dir(&self, _: &Path) -> io::Result<()> {
        unreachable!()
    }

    fn sync_dir(&self, _: &Path) -> io::Result<()> {
        unreachable!()
    }

    fn create(&self, _: &Path) -> io::Result<Box<dyn NewFile>> {
        unreachable!()
    }

    fn rename(&self, _: &Path, _: &Path) -> io::Result<()> {
        unreachable!()
    }

    fn remove(&self, _: &Path) -> io::Result<()> {
        unreachable!()
    }

    fn list(&self, _: &Path) -> io::Result<Names> {
        unreachable!()
    }
}

#[test]
fn the_lease_is_given_back_before_the_file_is_opened() {
    on_both(|data, source| {
        let out = Arc::<AtomicUsize>::default();
        let seen = Arc::<Mutex<Vec<usize>>>::default();
        let path = data.0.clone();
        let mut store = match source {
            0 => data.store(Leased(OneAtATime { data: path }, Arc::clone(&out))),
            _ => data.store(Leased(KeepsOpen::new(path), Arc::clone(&out))),
        };
        let blob = deliver(&store, ALICE, 1, b"body");
        let looks = Looks {
            out,
            seen: Arc::clone(&seen),
        };
        store.blobs = FsBlobStore::on(data.0.clone(), looks);
        assert_eq!(open(&store, ALICE, blob), Ok(b"body".to_vec()));
        assert_eq!(*seen.lock().unwrap(), [0]);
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
