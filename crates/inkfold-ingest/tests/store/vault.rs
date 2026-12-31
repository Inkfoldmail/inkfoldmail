//! A vault in a temporary directory, and the records that it gets.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::thread;
use std::time::{Duration, Instant};

use inkfold_evp::{Deliver, Uuid};
use inkfold_ingest::{Checked, Ingest, Outcome, Take, Why, Work};
use inkfold_store::{
    AccountHandle, AccountStore, AccountUuid, AuthContext, CreateAccount, Created, Databases,
    InsertDelivery, ItemType, Lease, LeaseError, MessageStore, PushHandle, PushHandles, PushSink,
    Role, database_path,
};
use inkfold_tenancy::{AccountDbPool, Error};

pub const A: [u8; 16] = [0xa0; 16];
pub const B: [u8; 16] = [0xb0; 16];
pub const D: [u8; 16] = [0xd0; 16];
pub const TRY_AGAIN: Outcome = Outcome::Refused(Why::TryAgain);
pub const ROOM: i64 = 100_000_000;
const WAIT: Duration = Duration::from_secs(30);

/// What the next writer does in place of coming at once.
#[derive(Clone, Copy)]
pub enum Fault {
    Answer(LeaseError),
    DeleteTheBlob,
}

struct Pool {
    data: PathBuf,
    accounts: AccountDbPool<AccountUuid>,
    writer: Mutex<Option<Fault>>,
    reader: Mutex<Option<LeaseError>>,
    /// The files below `blobs` when the fault came.
    blobs: AtomicUsize,
}

struct Joined(Arc<Pool>);

fn lease_error(error: Error) -> LeaseError {
    match error {
        Error::Busy => LeaseError::Busy,
        Error::NoDatabase => LeaseError::NoDatabase,
        Error::NoSpace => LeaseError::NoSpace,
        _ => LeaseError::Failed,
    }
}

impl Databases for Joined {
    fn writer(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        // Once only, so that a second try of the crate would succeed and be seen.
        let fault = self.0.writer.lock().unwrap().take();
        if let Some(fault) = fault {
            let blobs = blobs(&self.0.data, a);
            self.0.blobs.store(blobs.len(), Ordering::SeqCst);
            match fault {
                Fault::Answer(error) => return Err(error),
                Fault::DeleteTheBlob => {
                    for blob in blobs.keys() {
                        fs::remove_file(blob).unwrap();
                    }
                }
            }
        }
        let lease = self.0.accounts.writer(&a, WAIT).map_err(lease_error)?;
        Ok(Lease::new(lease))
    }

    fn reader(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        if let Some(error) = self.0.reader.lock().unwrap().take() {
            return Err(error);
        }
        let lease = self.0.accounts.reader(&a, WAIT).map_err(lease_error)?;
        Ok(Lease::new(lease))
    }
}

/// The data directory. It goes when the test ends.
pub struct Data(pub PathBuf);

impl Data {
    pub fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let name = format!(
            "inkfold-ingest-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let data = std::env::temp_dir().join(name);
        fs::create_dir(&data).unwrap();
        Self(data)
    }

    pub fn account(&self, a: [u8; 16]) -> PathBuf {
        let database = database_path(&self.0, AccountUuid(a));
        database.parent().unwrap().to_owned()
    }
}

impl Drop for Data {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).ok();
    }
}

/// What a call of the sink gave: the account, and each device with its handle.
pub type Call = ([u8; 16], Vec<([u8; 16], [u8; 32])>);

/// A sink that writes down its calls.
#[derive(Default)]
struct Sink(Mutex<Vec<Call>>);

impl PushSink for Sink {
    fn committed(&self, account: AccountUuid, handles: PushHandles) {
        let handles = PushHandles::open(handles);
        let handles = handles.iter().map(|(d, h)| (*d, *h.bytes())).collect();
        self.0.lock().unwrap().push((account.0, handles));
    }
}

/// The store of a data directory with an [`Ingest`] on it. Dropped, it closes them.
pub struct Vault {
    store: Arc<AccountStore>,
    pool: Arc<Pool>,
    sink: Arc<Sink>,
    pub ingest: Arc<Ingest>,
}

impl Vault {
    pub fn open(data: &Data) -> Self {
        static NAMES: AtomicU64 = AtomicU64::new(1);
        let root = data.0.clone();
        let started = Instant::now();
        let accounts = AccountDbPool::new(
            8192,
            move |a: &AccountUuid| database_path(&root, *a),
            move || started.elapsed(),
        );
        let pool = Arc::new(Pool {
            data: data.0.clone(),
            accounts: accounts.unwrap(),
            writer: Mutex::default(),
            reader: Mutex::default(),
            blobs: AtomicUsize::new(0),
        });
        let store = AccountStore::new(&data.0, Joined(Arc::clone(&pool))).unwrap();
        let random = || {
            let name = NAMES.fetch_add(1, Ordering::Relaxed);
            Some(u128::from(name).to_le_bytes())
        };
        let insert = InsertDelivery::made_by_vault_core(Arc::clone(&store), random);
        let sink = Arc::new(Sink::default());
        Self {
            store,
            pool,
            ingest: Arc::new(Ingest::new(insert, Arc::clone(&sink) as Arc<dyn PushSink>)),
            sink,
        }
    }

    /// An account without mailboxes, with this quota.
    pub fn create(&self, data: &Data, a: [u8; 16], limit: i64) {
        fs::create_dir_all(data.account(a)).unwrap();
        let create = CreateAccount::made_by_vault_core(Arc::clone(&self.store));
        assert_eq!(create.create(AccountUuid(a), limit), Created::Made);
    }

    /// An account with both mailboxes: Inbox is 1 and Junk is 2. The store has settled it, so the next writer that an
    /// insert takes is the one after its blob.
    pub fn account(&self, data: &Data, a: [u8; 16], limit: i64) {
        self.create(data, a, limit);
        let handle = self.handle(a);
        assert_eq!(handle.add_mailbox(Role::Inbox, b"name"), Ok(1));
        assert_eq!(handle.add_mailbox(Role::Junk, b"name"), Ok(2));
    }

    pub fn handle(&self, a: [u8; 16]) -> AccountHandle {
        let a = AccountUuid(a);
        let auth = AuthContext::made_by_vault_core(a);
        self.store.account(a, &auth).ok().unwrap()
    }

    /// Gives `device` the handle of 32 times `byte`. `standing` are the devices that stand.
    pub fn set_push(&self, a: [u8; 16], device: [u8; 16], byte: u8, standing: &[[u8; 16]]) {
        let handle = PushHandle::new(&[byte; 32]);
        let set = self.handle(a).set_push_handle(device, &handle, 1, standing);
        set.ok().unwrap();
    }

    /// A second [`Ingest`] on the same store, with another sink.
    pub fn ingest_with(&self, sink: Arc<dyn PushSink>) -> Arc<Ingest> {
        let insert = InsertDelivery::made_by_vault_core(Arc::clone(&self.store), || Some([9; 16]));
        Arc::new(Ingest::new(insert, sink))
    }

    /// A second [`Ingest`] on the same store and sink, whose source of random bytes gives none.
    pub fn ingest_without_random(&self) -> Arc<Ingest> {
        let insert = InsertDelivery::made_by_vault_core(Arc::clone(&self.store), || None);
        let sink = Arc::clone(&self.sink) as Arc<dyn PushSink>;
        Arc::new(Ingest::new(insert, sink))
    }

    /// The calls of the sink since the last time.
    pub fn pushed(&self) -> Vec<Call> {
        std::mem::take(&mut *self.sink.0.lock().unwrap())
    }

    /// The ids of the messages in the order in which they came.
    pub fn messages(&self, a: [u8; 16]) -> Vec<i64> {
        let most = NonZeroUsize::new(1000).unwrap();
        let changes = self.handle(a).changes(ItemType::EncryptedEmail, 0, most);
        let rows = changes.ok().unwrap().rows;
        rows.iter().map(|row| row.item_id).collect()
    }

    pub fn used(&self, a: [u8; 16]) -> i64 {
        self.handle(a).usage().ok().unwrap().used
    }

    pub fn body(&self, a: [u8; 16], id: i64) -> Vec<u8> {
        let mut body = Vec::new();
        let mut file = self.handle(a).body(id).unwrap();
        file.read_to_end(&mut body).unwrap();
        body
    }

    /// `ingest_dedupe.at`, which no door of the store gives.
    pub fn remembered_at(&self, a: [u8; 16]) -> i64 {
        let lease = self.pool.accounts.reader(&AccountUuid(a), WAIT).unwrap();
        let sql = "SELECT at FROM ingest_dedupe";
        lease.query_row(sql, [], |row| row.get(0)).unwrap()
    }

    pub fn next_writer(&self, fault: Fault) {
        *self.pool.writer.lock().unwrap() = Some(fault);
    }

    pub fn next_reader(&self, error: LeaseError) {
        *self.pool.reader.lock().unwrap() = Some(error);
    }

    /// Whether the fault came, and how many files the account had below `blobs` then.
    pub fn blobs_at_the_fault(&self) -> usize {
        assert!(self.pool.writer.lock().unwrap().is_none(), "no fault came");
        self.pool.blobs.load(Ordering::SeqCst)
    }

    /// Nothing of a delivery: no row, no charge, and no file, not even a temporary one.
    #[track_caller]
    pub fn assert_empty(&self, data: &Data, a: [u8; 16]) {
        assert!(self.messages(a).is_empty(), "a row is left");
        assert_eq!(self.used(a), 0);
        assert_eq!(blobs(&data.0, AccountUuid(a)).len(), 0, "a file is left");
    }
}

/// A record as the edge sends it.
#[derive(Clone)]
pub struct Record {
    pub delivery_id: [u8; 16],
    pub account: [u8; 16],
    /// Inside `routing`.
    pub inner_account: [u8; 16],
    pub mailbox: u8,
    pub seipd: Vec<u8>,
    pub previews: usize,
}

/// `pkesk`, `envelope` and `routing` of every record here.
pub const SMALL: i64 = 5 + 8 + 39;

impl Record {
    pub fn new(delivery_id: [u8; 16], account: [u8; 16], seipd: &[u8]) -> Self {
        Self {
            delivery_id,
            account,
            inner_account: account,
            mailbox: 0,
            seipd: seipd.to_vec(),
            previews: 0,
        }
    }

    /// The bytes of SCR-047: version, account, mailbox, hour, bucket, delivery id.
    pub fn routing(&self) -> Vec<u8> {
        [
            &[1][..],
            &self.inner_account,
            &[self.mailbox],
            &[0x00, 0x07, 0x8a, 0x20],
            &[2],
            &self.delivery_id,
        ]
        .concat()
    }

    fn deliver<'a>(&self, routing: &'a [u8]) -> Deliver<'a> {
        let len = |bytes: usize| u32::try_from(bytes).unwrap();
        Deliver {
            delivery_id: self.delivery_id,
            account: Uuid(self.account),
            routing,
            seal_epoch: 16_909_060,
            lens: [5, 8, len(self.seipd.len()), len(self.previews)],
            edge_sig: [[0x55; 32], [0x66; 32]],
        }
    }

    /// Calls the store with a body of the test's own.
    pub fn take(&self, ingest: &Ingest, body: &mut dyn Read) -> Outcome {
        let routing = self.routing();
        let checked = Checked::new(&self.deliver(&routing), false).ok().unwrap();
        ingest.take(&checked, b"pkesk", b"envelope", body)
    }

    /// Calls the store with the whole body.
    pub fn store(&self, ingest: &Ingest) -> Outcome {
        self.take(ingest, &mut &self.seipd[..])
    }

    /// The first `bytes` bytes of the record through a [`Work`], in pieces, and then the end of the link.
    pub fn arrive(&self, ingest: &Arc<Ingest>, bytes: usize) -> Result<Outcome, Why> {
        let routing = self.routing();
        let work = Arc::new(Work::default());
        let mut begun = work.begin(ingest, &self.deliver(&routing), false)?;
        let mut parts = begun.parts.take().unwrap();
        let previews = vec![0x77; self.previews];
        let record = [b"pkeskenvelope", &self.seipd[..], &previews].concat();
        for piece in record[..bytes].chunks(65_536) {
            wait(parts.piece(piece));
        }
        drop(parts);
        Ok(wait(begun.ending.outcome()))
    }

    pub fn len(&self) -> usize {
        13 + self.seipd.len() + self.previews
    }
}

/// A body that nobody may read.
pub struct Unread;

impl Read for Unread {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        panic!("the body was read");
    }
}

/// Every file below a directory with its bytes, and every directory without any.
pub fn tree(root: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    let mut found = BTreeMap::new();
    let mut directories = vec![root.to_owned()];
    while let Some(directory) = directories.pop() {
        for entry in fs::read_dir(&directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                directories.push(path.clone());
                found.insert(path, None);
            } else {
                let bytes = fs::read(&path).unwrap();
                found.insert(path, Some(bytes));
            }
        }
    }
    found
}

/// The files below `blobs`, the temporary ones too.
fn blobs(data: &Path, a: AccountUuid) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    let blobs = database_path(data, a).with_file_name("blobs");
    let mut found = if blobs.is_dir() {
        tree(&blobs)
    } else {
        BTreeMap::new()
    };
    found.retain(|_, bytes| bytes.is_some());
    found
}

/// Runs a future to its end, and fails the test after 30 s.
#[track_caller]
fn wait<T>(future: impl Future<Output = T>) -> T {
    let mut future = pin!(future);
    let late = Instant::now() + WAIT;
    loop {
        if let Poll::Ready(value) = future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            return value;
        }
        assert!(Instant::now() < late, "nothing came");
        thread::sleep(Duration::from_millis(1));
    }
}
