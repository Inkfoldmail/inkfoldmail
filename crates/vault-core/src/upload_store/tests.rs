//! On the real store and the real pool, in a temporary directory.

use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::Instant;

use inkfold_store::{
    AccountHandle, CreateAccount, Created, Databases, FirstKeys, Lease, LeaseError, NewDevice,
    NewSubmission, SubmissionRefused, SubmissionSet, SweepAccount, Sweeping, database_path,
};
use inkfold_tenancy::AccountDbPool;

use super::*;

const A: AccountId = AccountId([0xa1; 16]);
const B: AccountId = AccountId([0xb2; 16]);
const DAY: Duration = Duration::from_hours(24);
const WAIT: Duration = Duration::from_secs(30);
/// A limit that no test but [`the_bounds`] comes near.
const MOST: u64 = 1_000_000;

struct Joined(Arc<AccountDbPool<AccountUuid>>);

impl Databases for Joined {
    fn writer(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        let lease = self.0.writer(&a, WAIT);
        lease.map(Lease::new).map_err(|_| LeaseError::Failed)
    }

    fn reader(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        let lease = self.0.reader(&a, WAIT);
        lease.map(Lease::new).map_err(|_| LeaseError::Failed)
    }
}

/// A data directory with a store on it. It goes when the test ends.
struct Vault {
    data: PathBuf,
    pool: Arc<AccountDbPool<AccountUuid>>,
    store: Arc<AccountStore>,
}

impl Vault {
    /// With the accounts [`A`] and [`B`], and this quota for each.
    fn new(quota: i64) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let next = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("inkfold-upload-store-{}-{next}", std::process::id());
        let data = std::env::temp_dir().join(name);
        fs::create_dir(&data).unwrap();
        let (root, started) = (data.clone(), Instant::now());
        let path = move |a: &AccountUuid| database_path(&root, *a);
        let pool = AccountDbPool::new(8_192, path, move || started.elapsed());
        let pool = Arc::new(pool.unwrap());
        let store = AccountStore::new(&data, Joined(Arc::clone(&pool))).unwrap();
        let create = CreateAccount::made_by_vault_core(Arc::clone(&store));
        for AccountId(a) in [A, B] {
            let a = AccountUuid(a);
            fs::create_dir_all(database_path(&data, a).parent().unwrap()).unwrap();
            assert_eq!(create.create(a, quota), Created::Made);
        }
        Self { data, pool, store }
    }

    /// The blobs get the names 1, 2, 3 and so on.
    fn uploads(&self) -> UploadStore<impl Fn() -> Option<[u8; 16]> + Send + Sync + use<>> {
        let next = AtomicU8::new(1);
        let random = move || Some([next.fetch_add(1, Ordering::Relaxed); 16]);
        UploadStore::new(Arc::clone(&self.store), random, DAY)
    }

    fn handle(&self, AccountId(a): AccountId) -> AccountHandle {
        let auth = AuthContext::made_by_vault_core(AccountUuid(a));
        self.store.account(AccountUuid(a), &auth).ok().unwrap()
    }

    /// What is charged, and how many files there are, the temporary ones too.
    fn holds(&self, a: AccountId) -> (i64, usize) {
        let used = self.handle(a).usage().ok().unwrap().used;
        let blobs = database_path(&self.data, AccountUuid(a.0)).with_file_name("blobs");
        (used, files(&blobs))
    }

    /// Sends the blob, as `EmailSubmission/set` will.
    fn send(&self, a: AccountId, BlobId(blob): BlobId) -> Result<&'static str, SubmissionRefused> {
        let new = NewSubmission {
            id: [9; 16],
            blob: inkfold_store::BlobId(blob),
            key_id: [0; 32],
            key_is_valid: true,
            recipients: 1,
            hold_until: None,
        };
        let set = SubmissionSet {
            create: &[new],
            cancel: &[],
            now: SystemTime::now(),
        };
        let done = self
            .handle(a)
            .set_submissions(&set, |done| Some(done.created[0]));
        done.unwrap().unwrap()
    }

    fn sweep(&self, AccountId(a): AccountId, second: i64) -> Sweeping {
        let sweep = SweepAccount::made_by_vault_core(Arc::clone(&self.store));
        let now = Duration::from_secs(second.try_into().unwrap());
        sweep.sweep(AccountUuid(a), SystemTime::UNIX_EPOCH + now)
    }
}

impl Drop for Vault {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.data).ok();
    }
}

fn files(path: &Path) -> usize {
    let Ok(entries) = fs::read_dir(path) else {
        return usize::from(path.is_file());
    };
    entries.map(|entry| files(&entry.unwrap().path())).sum()
}

/// A reader that does this for each read.
struct By<F>(F);

impl<F: FnMut() -> io::Result<usize>> Read for By<F> {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        (self.0)()
    }
}

fn unread() -> impl Read {
    By(|| panic!("the body was read"))
}

/// Card T22d4c: the key is the one of this account's device with this id.
#[test]
fn inv_11_a_device_key_is_the_one_of_the_account_and_the_device() {
    let vault = Vault::new(1_000_000);
    let keys = FirstKeys {
        device: NewDevice {
            id: [0xd0; 16],
            pubkey: [7; 32],
        },
        signed_device_list: &[1],
        wrapped_arks: &[1; 213],
        wrapped_openpgp: &[1; 97],
        wrapped_mek: &[1; 126],
        wrapped_thread_hmac: &[1; 132],
        wrapped_aik: &[1; 124],
        enrolment_binding: &[1; 244],
    };
    vault
        .handle(A)
        .enrol(&keys, SystemTime::now())
        .ok()
        .unwrap();
    let of = |account, device| device_key(&vault.store, account, device).ok().unwrap();
    assert_eq!(of(A, [0xd0; 16]), Some([7; 32]));
    assert_eq!(of(A, [0xd1; 16]), None);
    assert_eq!(of(B, [0xd0; 16]), None);
}

#[test]
fn an_upload_is_stored_and_charged_once() {
    let vault = Vault::new(1_000);
    let uploads = vault.uploads();
    let first = uploads.put(A, &mut &b"sealed"[..], MOST).unwrap();
    let stored = Stored {
        blob: BlobId([1; 16]),
        size: 6,
    };
    assert_eq!(first, stored);
    assert_eq!(vault.holds(A), (6, 1));
    let second = uploads.put(A, &mut &b"sealed too"[..], MOST).unwrap();
    assert_eq!((second.blob, second.size), (BlobId([2; 16]), 10));
    assert_eq!(vault.holds(A), (16, 2));
    // The row is there, and its charge moves with it.
    assert_eq!(vault.send(A, first.blob), Ok("queued"));
    assert_eq!(vault.holds(A), (16, 2));
}

#[test]
fn nothing_is_stored_before_the_end_of_the_body() {
    let vault = Vault::new(1_000);
    let uploads = vault.uploads();
    let (arrived, all_arrived) = mpsc::channel();
    let (end, ends) = mpsc::channel();
    thread::scope(|scope| {
        let putting = scope.spawn(move || {
            let waits = By(move || {
                arrived.send(()).unwrap();
                ends.recv_timeout(WAIT).unwrap();
                Ok(0)
            });
            uploads.put(A, &mut b"sealed".chain(waits), MOST)
        });
        all_arrived.recv_timeout(WAIT).unwrap();
        assert_eq!(vault.holds(A).0, 0);
        let refused = vault.send(A, BlobId([1; 16]));
        assert_eq!(refused, Err(SubmissionRefused::NoSuchUpload));
        end.send(()).unwrap();
        assert_eq!(putting.join().unwrap().unwrap().size, 6);
    });
    assert_eq!(vault.holds(A), (6, 1));
}

#[test]
fn a_body_that_fails_leaves_nothing() {
    let vault = Vault::new(1_000_000);
    let uploads = vault.uploads();
    let body = vec![0x5a; 200_000];
    for bytes in [0, 100_000, 200_000] {
        // The second kind is that of a full disk, and it is still the body that failed.
        for kind in [ErrorKind::ConnectionAborted, ErrorKind::StorageFull] {
            let mut fails = body[..bytes].chain(By(|| Err(kind.into())));
            let refused = uploads.put(A, &mut fails, MOST);
            assert_eq!(refused, Err(Refusal::BodyFailed), "{bytes}, {kind}");
            assert_eq!(vault.holds(A), (0, 0), "{bytes}, {kind}");
        }
    }
    assert_eq!(uploads.put(A, &mut &body[..], MOST).unwrap().size, 200_000);
}

#[test]
fn the_bounds() {
    let vault = Vault::new(20);
    let uploads = vault.uploads();
    let body = [0x5a; 21];
    let put = |bytes: usize, most| {
        let stored = uploads.put(A, &mut &body[..bytes], most);
        stored.map(|stored| stored.size)
    };
    assert_eq!(put(11, 10), Err(Refusal::TooLarge));
    assert_eq!(vault.holds(A), (0, 0));
    assert_eq!(put(21, MOST), Err(Refusal::OverQuota));
    assert_eq!(vault.holds(A), (0, 0));
    assert_eq!(put(10, 10), Ok(10));
    assert_eq!(vault.holds(A), (10, 1));
    assert_eq!(put(11, MOST), Err(Refusal::OverQuota));
    assert_eq!(vault.holds(A), (10, 1));
    assert_eq!(put(10, MOST), Ok(10));
    assert_eq!(vault.holds(A), (20, 2));
    assert_eq!(put(1, MOST), Err(Refusal::OverQuota));
    assert_eq!(vault.holds(A), (20, 2));
}

#[test]
fn each_failure_has_its_refusal() {
    for (error, expected) in [
        (StoreError::OverBudget, Refusal::TooLarge),
        (StoreError::OverQuota, Refusal::OverQuota),
        (StoreError::NoSpace, Refusal::NoSpace),
        (
            StoreError::Reader(ErrorKind::StorageFull),
            Refusal::BodyFailed,
        ),
    ] {
        assert_eq!(refusal(error), expected, "{error:?}");
    }
    for error in [
        StoreError::NoSuchAccount,
        StoreError::NoSuchBlob,
        StoreError::BlobExists,
        StoreError::Disk(ErrorKind::PermissionDenied),
        StoreError::RelativePath,
        StoreError::SecondStore,
        StoreError::NotYourAccount,
        StoreError::NoSuchMessage,
        StoreError::CannotCalculateChanges,
        StoreError::StateMismatch,
        StoreError::CommitFailed,
        StoreError::TooLarge,
        StoreError::TooManyKeys,
        StoreError::KeywordLength,
        StoreError::NameLength,
        StoreError::LabelLength,
        StoreError::KeyLength,
        StoreError::NotEnrolled,
        StoreError::NoSuchDevice,
        StoreError::MailboxExists,
        StoreError::Busy,
        StoreError::NoConnection,
        StoreError::WrongDatabase,
        StoreError::Setting("foreign_keys"),
        StoreError::TemporaryObjects,
        StoreError::NotMigrated,
        StoreError::DatabaseNewer,
        StoreError::DatabaseInUse,
        StoreError::Database(1),
    ] {
        assert_eq!(refusal(error), Refusal::StoreFailed, "{error:?}");
    }
}

/// Only a blob that no message has is `404`; a lost file is our fault.
#[test]
fn each_failure_of_open_has_its_refusal() {
    assert_eq!(not_opened(StoreError::NoSuchBlob), Refusal::NoSuchBlob);
    for error in [
        StoreError::Disk(ErrorKind::NotFound),
        StoreError::OverBudget,
        StoreError::OverQuota,
        StoreError::NoSpace,
        StoreError::Reader(ErrorKind::StorageFull),
        StoreError::NoSuchAccount,
        StoreError::BlobExists,
        StoreError::RelativePath,
        StoreError::SecondStore,
        StoreError::NotYourAccount,
        StoreError::NoSuchMessage,
        StoreError::CannotCalculateChanges,
        StoreError::StateMismatch,
        StoreError::CommitFailed,
        StoreError::TooLarge,
        StoreError::TooManyKeys,
        StoreError::KeywordLength,
        StoreError::NameLength,
        StoreError::LabelLength,
        StoreError::KeyLength,
        StoreError::NotEnrolled,
        StoreError::NoSuchDevice,
        StoreError::MailboxExists,
        StoreError::Busy,
        StoreError::NoConnection,
        StoreError::WrongDatabase,
        StoreError::Setting("foreign_keys"),
        StoreError::TemporaryObjects,
        StoreError::NotMigrated,
        StoreError::DatabaseNewer,
        StoreError::DatabaseInUse,
        StoreError::Database(1),
    ] {
        assert_eq!(not_opened(error), Refusal::StoreFailed, "{error:?}");
    }
}

#[test]
fn the_upload_ends() {
    let vault = Vault::new(1_000);
    let second = || {
        let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
        i64::try_from(now.unwrap().as_secs()).unwrap()
    };
    let before = second();
    vault
        .uploads()
        .put(A, &mut &b"sealed"[..], MOST)
        .ok()
        .unwrap();
    let after = second();
    let lease = vault.pool.reader(&AccountUuid(A.0), WAIT).unwrap();
    let sql = "SELECT expires FROM upload";
    let expires: i64 = lease.query_row(sql, [], |row| row.get(0)).unwrap();
    drop(lease);
    assert!((before + 86_400..=after + 86_400).contains(&expires));

    let done = |deleted| Sweeping::Done {
        deleted,
        strange: 0,
    };
    assert_eq!(vault.sweep(A, expires - 1), done(0));
    assert_eq!(vault.holds(A), (6, 1));
    assert_eq!(vault.sweep(A, expires), done(1));
    assert_eq!(vault.holds(A), (0, 0));
}

#[test]
fn without_random_bytes_nothing_is_read() {
    let vault = Vault::new(1_000);
    let uploads = UploadStore::new(Arc::clone(&vault.store), || None, DAY);
    let refused = uploads.put(A, &mut unread(), MOST);
    assert_eq!(refused, Err(Refusal::StoreFailed));
    assert_eq!(vault.holds(A), (0, 0));
}

#[test]
fn inv_11_an_upload_stays_in_its_account() {
    let vault = Vault::new(1_000);
    let uploads = vault.uploads();
    uploads.put(B, &mut &b"of B"[..], MOST).ok().unwrap();
    let of_a = uploads.put(A, &mut &b"sealed"[..], MOST).unwrap();
    assert_eq!((vault.holds(A), vault.holds(B)), ((6, 1), (4, 1)));
    let refused = vault.send(B, of_a.blob);
    assert_eq!(refused, Err(SubmissionRefused::NoSuchUpload));
    assert_eq!((vault.holds(A), vault.holds(B)), ((6, 1), (4, 1)));
    assert_eq!(vault.send(A, of_a.blob), Ok("queued"));
}

/// Each failure that a test can bring about, with the exact text of its refusal.
#[test]
fn inv_7_a_refusal_names_no_id_no_path_and_no_byte() {
    let vault = Vault::new(10);
    let same = || Some([0xc3; 16]);
    let uploads = UploadStore::new(Arc::clone(&vault.store), same, DAY);
    let put = |a, mut body: &mut dyn Read, most| {
        let refused = uploads.put(a, &mut body, most).unwrap_err();
        format!("{refused:?}: {refused}")
    };
    let secret = &b"secret"[..];
    let mut fails = secret.chain(By(|| Err(io::Error::other("secret"))));
    assert_eq!(put(A, &mut fails, MOST), "BodyFailed: the body failed");
    assert_eq!(put(A, &mut &secret[..], 5), "TooLarge: too large");
    let twice = &mut secret.chain(secret);
    assert_eq!(put(A, twice, MOST), "OverQuota: over the quota");
    let nobody = AccountId([0xd4; 16]);
    let failed = "StoreFailed: the store failed";
    assert_eq!(put(nobody, &mut unread(), MOST), failed);
    uploads.put(A, &mut &secret[..], MOST).ok().unwrap();
    assert_eq!(put(A, &mut &b"more"[..], MOST), failed);
}
