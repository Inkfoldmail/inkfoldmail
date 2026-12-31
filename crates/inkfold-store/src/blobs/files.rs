//! The store on a real directory.

use std::fs;
use std::io::{self, ErrorKind, Read};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::Barrier;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, SystemTime};

use super::{BlobStore, FsBlobStore, Swept};
use crate::{AccountUuid, BlobId, Budget, StoreError};

const ALICE: AccountUuid = AccountUuid([
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
]);
const BOB: AccountUuid = AccountUuid([0xb0; 16]);
const ALICE_DIR: &str = "accounts/00112233-4455-6677-8899-aabbccddeeff";
const BLOB: BlobId = BlobId([
    0x0a, 0xbc, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
]);
const BLOB_NAME: &str = "0abc02030405060708090a0b0c0d0e0f";
const HOUR: Duration = Duration::from_hours(1);

/// The vault's `/data` for one test, with the directories of two accounts.
struct Vault {
    data: PathBuf,
    store: FsBlobStore,
}

impl Vault {
    fn new(test: &str) -> Self {
        let data =
            std::env::temp_dir().join(format!("inkfold-store-{}-{test}", std::process::id()));
        if data.exists() {
            fs::remove_dir_all(&data).unwrap(); // left by a run that failed
        }
        fs::create_dir_all(data.join(ALICE_DIR)).unwrap();
        fs::create_dir(data.join("accounts/b0b0b0b0-b0b0-b0b0-b0b0-b0b0b0b0b0b0")).unwrap();
        Self {
            store: FsBlobStore::new(data.clone()),
            data,
        }
    }

    fn blobs(&self) -> PathBuf {
        self.data.join(ALICE_DIR).join("blobs")
    }

    fn put(&self, a: AccountUuid, b: BlobId, mut data: &[u8]) -> Result<(), StoreError> {
        self.store
            .put_tmp(a, b, &mut data, &mut Budget::new(usize::MAX))
    }

    fn save(&self, a: AccountUuid, b: BlobId, data: &[u8]) -> Result<(), StoreError> {
        self.put(a, b, data)?;
        self.store.commit(a, b)
    }

    fn read(&self, a: AccountUuid, b: BlobId) -> Result<Vec<u8>, StoreError> {
        let mut data = Vec::new();
        let (length, mut open) = self.store.get(a, b)?;
        open.read_to_end(&mut data).unwrap();
        assert_eq!(length, data.len() as u64);
        Ok(data)
    }

    /// A sweep of Alice's account in which nothing is referred to.
    fn sweep(&self, now: SystemTime) -> Swept {
        self.store
            .sweep(ALICE, now, &mut |b| self.drop_blob(ALICE, b))
            .unwrap()
    }

    /// Deletes a blob for a sweep, as one that is not in use.
    fn drop_blob(&self, a: AccountUuid, b: BlobId) -> Result<bool, StoreError> {
        self.store.delete(a, b).map(|()| true)
    }
}

impl Drop for Vault {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.data).ok();
    }
}

fn modified(file: &Path) -> SystemTime {
    fs::metadata(file).unwrap().modified().unwrap()
}

/// An id for each number, spread over the directories as random ids are.
fn number(n: u32) -> BlobId {
    let mut id = [0; 16];
    id[..4].copy_from_slice(&n.wrapping_mul(0x9e37_79b9).to_be_bytes());
    BlobId(id)
}

#[test]
fn the_names_are_those_of_scr_032_and_open_to_the_owner_only() {
    let vault = Vault::new("names");
    vault.put(ALICE, BLOB, b"body").unwrap();
    let tmp = vault.blobs().join("tmp").join(BLOB_NAME);
    assert_eq!(fs::read(&tmp).unwrap(), b"body");
    assert_eq!(vault.read(ALICE, BLOB), Err(StoreError::NoSuchBlob));

    vault.store.commit(ALICE, BLOB).unwrap();
    let file = vault.blobs().join("0a/bc").join(BLOB_NAME);
    assert_eq!(fs::read(&file).unwrap(), b"body");
    assert!(!tmp.exists());
    assert_eq!(vault.read(ALICE, BLOB).unwrap(), b"body");

    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&file), 0o600);
    for dir in ["", "tmp", "0a", "0a/bc"] {
        assert_eq!(mode(&vault.blobs().join(dir)), 0o700, "{dir}");
    }
}

#[test]
fn a_blob_that_exists_is_never_replaced() {
    let vault = Vault::new("exists");
    vault.put(ALICE, BLOB, b"first").unwrap();
    assert_eq!(
        vault.put(ALICE, BLOB, b"second"),
        Err(StoreError::BlobExists)
    );
    vault.store.commit(ALICE, BLOB).unwrap();
    assert_eq!(
        vault.save(ALICE, BLOB, b"third"),
        Err(StoreError::BlobExists)
    );
    assert_eq!(vault.read(ALICE, BLOB).unwrap(), b"first");
}

#[test]
fn what_is_not_there() {
    let vault = Vault::new("missing");
    let store = &vault.store;
    // Before and after the account has its first directories.
    for _ in 0..2 {
        assert_eq!(store.commit(ALICE, BLOB), Err(StoreError::NoSuchBlob));
        assert_eq!(vault.read(ALICE, BLOB), Err(StoreError::NoSuchBlob));
        assert_eq!(store.delete(ALICE, BLOB), Ok(()));
        assert_eq!(vault.sweep(SystemTime::now()), Swept::default());
        vault.save(ALICE, number(1), b"other").unwrap();
        store.delete(ALICE, number(1)).unwrap();
        assert_eq!(vault.read(ALICE, number(1)), Err(StoreError::NoSuchBlob));
    }
}

#[test]
fn a_deleted_account_does_not_come_back() {
    let vault = Vault::new("account");
    let accounts = vault.data.join("accounts");
    let nobody = AccountUuid([1; 16]);
    let before = fs::read_dir(&accounts).unwrap().count();
    assert_eq!(
        vault.put(nobody, BLOB, b"late"),
        Err(StoreError::NoSuchAccount)
    );
    assert_eq!(
        vault.store.commit(nobody, BLOB),
        Err(StoreError::NoSuchAccount)
    );
    assert_eq!(
        vault.store.delete(nobody, BLOB),
        Err(StoreError::NoSuchAccount)
    );
    assert_eq!(vault.read(nobody, BLOB), Err(StoreError::NoSuchAccount));
    let swept = vault.store.sweep(nobody, SystemTime::now(), &mut |b| {
        vault.drop_blob(nobody, b)
    });
    assert_eq!(swept, Err(StoreError::NoSuchAccount));
    assert_eq!(fs::read_dir(&accounts).unwrap().count(), before);
}

#[test]
fn inv_5_a_blob_takes_no_more_than_its_budget() {
    let vault = Vault::new("budget");
    let body = [1; 100];
    let mut budget = Budget::new(99);
    let refused = vault
        .store
        .put_tmp(ALICE, BLOB, &mut &body[..], &mut budget);
    assert_eq!(refused, Err(StoreError::OverBudget));
    for (blob, bytes, left) in [(1, 100, 0), (2, 101, 1)] {
        let mut budget = Budget::new(bytes);
        vault
            .store
            .put_tmp(ALICE, number(blob), &mut &body[..], &mut budget)
            .unwrap();
        assert_eq!(budget.remaining(), left);
    }
    let mut budget = Budget::new(1_000_000);
    let endless = vault
        .store
        .put_tmp(ALICE, BLOB, &mut io::repeat(1), &mut budget);
    assert_eq!(endless, Err(StoreError::OverBudget));
    // Only the two that fitted.
    assert_eq!(fs::read_dir(vault.blobs().join("tmp")).unwrap().count(), 2);
}

/// Fails with each error in turn, then ends.
struct Failing(Vec<io::Error>);

impl Read for Failing {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        self.0.pop().map_or(Ok(0), Err)
    }
}

#[test]
fn inv_7_an_error_repeats_nothing_of_the_input() {
    let vault = Vault::new("reader");
    let put = |error| {
        let mut reader = Failing(vec![error]);
        vault
            .store
            .put_tmp(ALICE, BLOB, &mut reader, &mut Budget::new(1000))
    };
    // A reader's full disk is not ours.
    for kind in [ErrorKind::Other, ErrorKind::StorageFull] {
        let error = put(io::Error::new(kind, "MARKER")).unwrap_err();
        assert_eq!(error, StoreError::Reader(kind));
        assert!(!format!("{error:?} {error}").contains("MARKER"));
    }
    assert_eq!(put(ErrorKind::Interrupted.into()), Ok(()));
}

#[test]
fn every_error_has_a_text_of_its_own() {
    let kind = ErrorKind::PermissionDenied;
    let texts = [
        (StoreError::OverBudget, "blob over the budget"),
        (
            StoreError::SecondStore,
            "the data directory has a store already",
        ),
        (StoreError::NotYourAccount, "not the account of this user"),
        (StoreError::NoSuchMessage, "no such message"),
        (
            StoreError::CannotCalculateChanges,
            "cannot calculate the changes",
        ),
        (StoreError::StateMismatch, "the account is in another state"),
        (
            StoreError::CommitFailed,
            "not known whether the changes were stored",
        ),
        (StoreError::NameLength, "the name is empty or too long"),
        (
            StoreError::MailboxExists,
            "there is a mailbox with this role",
        ),
        (
            StoreError::WrongDatabase,
            "the connection leads to another database",
        ),
        (StoreError::NoSpace, "no space left"),
        (StoreError::NoSuchAccount, "no such account"),
        (StoreError::NoSuchBlob, "no such blob"),
        (StoreError::BlobExists, "blob exists already"),
        (
            StoreError::Reader(kind),
            "reading the input failed: permission denied",
        ),
        (StoreError::Disk(kind), "disk failure: permission denied"),
        (
            StoreError::RelativePath,
            "the data directory must be an absolute path",
        ),
        (StoreError::Busy, "the account is busy"),
        (
            StoreError::NoConnection,
            "the account database could not be opened",
        ),
        (
            StoreError::Setting("synchronous"),
            "setting not in force: synchronous",
        ),
        (
            StoreError::TemporaryObjects,
            "the connection holds temporary objects",
        ),
        (
            StoreError::NotMigrated,
            "the account database is not migrated",
        ),
        (
            StoreError::DatabaseNewer,
            "the account database is newer than this program",
        ),
        (StoreError::DatabaseInUse, "the database is not empty"),
        (
            StoreError::Database(11),
            "database failure with SQLite code 11",
        ),
    ];
    for (error, text) in texts {
        assert_eq!(error.to_string(), text);
    }
    for full in [ErrorKind::StorageFull, ErrorKind::QuotaExceeded] {
        assert_eq!(StoreError::from(io::Error::from(full)), StoreError::NoSpace);
    }
    assert_eq!(
        StoreError::from(io::Error::from(kind)),
        StoreError::Disk(kind)
    );
}

#[test]
fn a_reader_that_claims_too_much_is_refused() {
    struct Liar;
    impl Read for Liar {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            Ok(buffer.len() + 1)
        }
    }
    let vault = Vault::new("liar");
    let result = vault
        .store
        .put_tmp(ALICE, BLOB, &mut Liar, &mut Budget::new(usize::MAX));
    assert_eq!(result, Err(StoreError::Reader(ErrorKind::InvalidData)));
}

#[test]
fn inv_11_an_account_reaches_only_its_own_blobs() {
    let vault = Vault::new("accounts");
    vault.save(ALICE, BLOB, b"alice").unwrap();
    assert_eq!(vault.read(BOB, BLOB), Err(StoreError::NoSuchBlob));
    vault.save(BOB, BLOB, b"bob").unwrap();
    assert_eq!(vault.read(ALICE, BLOB).unwrap(), b"alice");
    assert_eq!(vault.read(BOB, BLOB).unwrap(), b"bob");

    let later = SystemTime::now() + 2 * HOUR;
    assert_eq!(
        vault.sweep(later),
        Swept {
            blobs: 1,
            ..Swept::default()
        }
    );
    assert_eq!(vault.read(ALICE, BLOB), Err(StoreError::NoSuchBlob));
    assert_eq!(vault.read(BOB, BLOB).unwrap(), b"bob");

    vault.save(ALICE, BLOB, b"again").unwrap();
    vault.store.delete(BOB, BLOB).unwrap();
    assert_eq!(vault.read(BOB, BLOB), Err(StoreError::NoSuchBlob));
    assert_eq!(vault.read(ALICE, BLOB).unwrap(), b"again");
}

#[test]
fn a_sweep_takes_leftovers_from_the_age_of_one_hour() {
    let vault = Vault::new("sweep-age");
    let nanosecond = Duration::from_nanos(1);
    vault.put(ALICE, BLOB, b"left by a crash").unwrap();
    let written = modified(&vault.blobs().join("tmp").join(BLOB_NAME));
    // Dated in the future, and just too young.
    for now in [written - 2 * HOUR, written + HOUR - nanosecond] {
        assert_eq!(vault.sweep(now), Swept::default());
    }
    assert_eq!(
        vault.sweep(written + HOUR),
        Swept {
            temporary: 1,
            ..Swept::default()
        }
    );

    vault.save(ALICE, BLOB, b"orphan").unwrap();
    let written = modified(&vault.blobs().join("0a/bc").join(BLOB_NAME));
    for now in [written - 2 * HOUR, written + HOUR - nanosecond] {
        assert_eq!(vault.sweep(now), Swept::default());
    }
    let mut asked = Vec::new();
    let mut in_use = |b| {
        asked.push(b);
        Ok(false)
    };
    let kept = vault.store.sweep(ALICE, written + 1000 * HOUR, &mut in_use);
    assert_eq!((kept, asked), (Ok(Swept::default()), vec![BLOB]));
    assert_eq!(
        vault.sweep(written + HOUR),
        Swept {
            blobs: 1,
            ..Swept::default()
        }
    );
    assert_eq!(vault.read(ALICE, BLOB), Err(StoreError::NoSuchBlob));
}

#[test]
fn a_sweep_stops_when_the_question_fails() {
    let vault = Vault::new("sweep-error");
    for n in 0..5 {
        vault.save(ALICE, number(n), b"blob").unwrap();
    }
    let mut asked = 0;
    let mut fails_second = |b| {
        asked += 1;
        if asked == 2 {
            Err(StoreError::Disk(ErrorKind::Other))
        } else {
            vault.drop_blob(ALICE, b)
        }
    };
    let result = vault
        .store
        .sweep(ALICE, SystemTime::now() + 2 * HOUR, &mut fails_second);
    assert_eq!(
        (result, asked),
        (Err(StoreError::Disk(ErrorKind::Other)), 2)
    );
    let left = (0..5)
        .filter(|n| vault.read(ALICE, number(*n)).is_ok())
        .count();
    assert_eq!(left, 4);
}

#[test]
fn a_sweep_leaves_unknown_names_alone() {
    let vault = Vault::new("sweep-names");
    vault.save(ALICE, BLOB, b"blob").unwrap();
    vault.put(ALICE, number(1), b"temporary").unwrap();
    let files = [
        "notes",
        "0",                                      // too short for a directory
        "0b",                                     // a file, and only directories have this name
        "0a/bcd",                                 // too long for a directory
        "0a/bc/0abc",                             // too short for a blob
        "0a/bc/0abc02030405060708090a0b0c0d0e1F", // a capital
        "0a/bc/+abc02030405060708090a0b0c0d0e0f", // a sign
        "0a/bc/0abd02030405060708090a0b0c0d0e0f", // in the directory of other blobs
        "tmp/0abc02030405060708090a0b0c0d0e0f.part",
    ];
    for file in files {
        fs::write(vault.blobs().join(file), "").unwrap();
    }
    let directories = [
        "cache",
        "0a/c",
        "0a/bc/0abc02030405060708090a0b0c0d0e10", // only files have this name
        "tmp/0abc02030405060708090a0b0c0d0e10",
    ];
    for dir in directories {
        fs::create_dir(vault.blobs().join(dir)).unwrap();
    }
    let swept = vault.sweep(SystemTime::now() + 2 * HOUR);
    assert_eq!(
        swept,
        Swept {
            blobs: 1,
            temporary: 1,
            unknown: 13
        }
    );
    for path in files.iter().chain(&directories) {
        assert!(vault.blobs().join(path).exists(), "{path}");
    }
}

const NOT_A_DIRECTORY: StoreError = StoreError::Disk(ErrorKind::NotADirectory);

#[test]
fn inv_11_a_sweep_does_not_follow_a_link_to_the_blobs_of_another_account() {
    let vault = Vault::new("link-blobs");
    vault.save(BOB, BLOB, b"bob").unwrap();
    vault.put(BOB, number(1), b"bob").unwrap();
    let bobs = vault
        .data
        .join("accounts/b0b0b0b0-b0b0-b0b0-b0b0-b0b0b0b0b0b0/blobs");
    symlink(&bobs, vault.blobs()).unwrap();
    let later = SystemTime::now() + 2 * HOUR;
    let swept = vault
        .store
        .sweep(ALICE, later, &mut |b| vault.drop_blob(ALICE, b));
    assert_eq!(swept, Err(NOT_A_DIRECTORY));
    assert_eq!(vault.read(BOB, BLOB).unwrap(), b"bob");
    assert_eq!(fs::read_dir(bobs.join("tmp")).unwrap().count(), 1);
}

#[test]
fn inv_11_nothing_is_written_through_a_link_to_another_account() {
    let vault = Vault::new("link-account");
    let alice = vault.data.join(ALICE_DIR);
    let bob = vault
        .data
        .join("accounts/b0b0b0b0-b0b0-b0b0-b0b0-b0b0b0b0b0b0");
    fs::remove_dir(&alice).unwrap();
    symlink(&bob, &alice).unwrap();
    assert_eq!(vault.put(ALICE, BLOB, b"alice"), Err(NOT_A_DIRECTORY));
    assert_eq!(fs::read_dir(&bob).unwrap().count(), 0);
}

const LARGE: usize = 64 * 1024 * 1024;

fn pattern(at: usize) -> u8 {
    (at % 251).to_le_bytes()[0]
}

/// 64 MiB of a pattern. Each time the store asks for more, all it took before must be in the file.
struct Large {
    given: usize,
    file: PathBuf,
}

impl Read for Large {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        assert!(buffer.len() <= 1024 * 1024);
        assert_eq!(fs::metadata(&self.file)?.len(), self.given as u64);
        let length = buffer.len().min(LARGE - self.given);
        for (offset, byte) in buffer[..length].iter_mut().enumerate() {
            *byte = pattern(self.given + offset);
        }
        self.given += length;
        Ok(length)
    }
}

#[test]
fn a_large_blob_is_not_held_in_memory() {
    let vault = Vault::new("large");
    let mut large = Large {
        given: 0,
        file: vault.blobs().join("tmp").join(BLOB_NAME),
    };
    vault
        .store
        .put_tmp(ALICE, BLOB, &mut large, &mut Budget::new(LARGE))
        .unwrap();
    vault.store.commit(ALICE, BLOB).unwrap();

    let mut reader = vault.store.get(ALICE, BLOB).unwrap().1;
    let (mut at, mut buffer) = (0, vec![0; 1 << 20]);
    loop {
        let length = reader.read(&mut buffer).unwrap();
        if length == 0 {
            break;
        }
        for byte in &buffer[..length] {
            assert_eq!(*byte, pattern(at));
            at += 1;
        }
    }
    assert_eq!(at, LARGE);
}

fn body(n: u32) -> Vec<u8> {
    n.to_le_bytes().repeat(5000)
}

#[test]
fn many_blobs_at_once_while_a_sweep_runs() {
    const THREADS: u32 = 8;
    const EACH: u32 = 16;
    let vault = Vault::new("many");
    let done = AtomicBool::new(false);
    thread::scope(|scope| {
        let sweeper = scope.spawn(|| {
            let mut sweeps = 0;
            while !done.load(Ordering::Relaxed) {
                assert_eq!(vault.sweep(SystemTime::now()), Swept::default());
                sweeps += 1;
            }
            sweeps
        });
        let write = |thread: u32| {
            for n in thread * EACH..(thread + 1) * EACH {
                vault.save(ALICE, number(n), &body(n)).unwrap();
            }
        };
        let writers: Vec<_> = (0..THREADS)
            .map(|thread| scope.spawn(move || write(thread)))
            .collect();
        let results: Vec<_> = writers
            .into_iter()
            .map(thread::ScopedJoinHandle::join)
            .collect();
        done.store(true, Ordering::Relaxed);
        assert!(sweeper.join().unwrap() > 0);
        assert!(results.iter().all(Result::is_ok));
    });
    for n in 0..THREADS * EACH {
        assert_eq!(vault.read(ALICE, number(n)).unwrap(), body(n));
    }
    let swept = vault.sweep(SystemTime::now() + 2 * HOUR);
    assert_eq!(
        swept,
        Swept {
            blobs: u64::from(THREADS * EACH),
            ..Swept::default()
        }
    );
}

#[test]
fn of_two_writers_of_one_id_exactly_one_succeeds() {
    let vault = Vault::new("twice");
    for n in 0..50 {
        let start = Barrier::new(2);
        let write = |data: &'static [u8]| {
            start.wait();
            vault.save(ALICE, number(n), data)
        };
        let (one, two) = thread::scope(|scope| {
            let one = scope.spawn(|| write(b"one"));
            let two = scope.spawn(|| write(b"two"));
            (one.join().unwrap(), two.join().unwrap())
        });
        let kept: &[u8] = match (one, two) {
            (Ok(()), Err(StoreError::BlobExists)) => b"one",
            (Err(StoreError::BlobExists), Ok(())) => b"two",
            both => panic!("{both:?}"),
        };
        assert_eq!(vault.read(ALICE, number(n)).unwrap(), kept);
    }
}

#[test]
fn a_reader_of_a_blob_that_is_deleted_gets_all_of_it_or_an_error() {
    let vault = Vault::new("delete");
    for n in 0..30 {
        vault.save(ALICE, number(n), &body(n)).unwrap();
        let mut open = vault.store.get(ALICE, number(n)).unwrap().1;
        let start = Barrier::new(2);
        thread::scope(|scope| {
            scope.spawn(|| {
                start.wait();
                vault.store.delete(ALICE, number(n)).unwrap();
            });
            start.wait();
            let mut data = Vec::new();
            open.read_to_end(&mut data).unwrap();
            assert_eq!(data, body(n));
            match vault.read(ALICE, number(n)) {
                Ok(data) => assert_eq!(data, body(n)),
                Err(error) => assert_eq!(error, StoreError::NoSuchBlob),
            }
        });
    }
}
