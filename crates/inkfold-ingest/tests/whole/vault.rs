//! The data directory, the pool joined to the store (as `vault-core` will join them), and what a test reads from it.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime};

use inkfold_store::{
    AccountHandle, AccountStore, AccountUuid, AuthContext, CreateAccount, Created, Databases,
    ItemType, Lease, LeaseError, Message, MessageStore, Role, database_path,
};
use inkfold_tenancy::{AccountDbPool, Error};

const WAIT: Duration = Duration::from_secs(30);
/// A file beside the data directory: the source of connections says that the disk is full while it is there.
pub const FULL: &str = "full";

/// A temporary directory with the data directory in it, so that markers stay out of what is compared.
pub struct Dir(pub PathBuf);

impl Dir {
    pub fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        // A killed run leaves its folders, and a later process can have its id. The time keeps the names apart,
        // and `create_dir` fails on a folder that is there.
        let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
        let nanos = now.unwrap().as_nanos();
        let name = format!("inkfold-whole-{}-{nanos}-{number}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        fs::create_dir(&dir).unwrap();
        fs::create_dir(dir.join("data")).unwrap();
        Self(dir)
    }

    pub fn data(&self) -> PathBuf {
        self.0.join("data")
    }

    /// The data directory as it is now, copied, so that opening it does not repair what the next child must.
    pub fn copy(&self) -> Self {
        let copy = Self::new();
        for (path, bytes) in tree(&self.data()) {
            let to = copy.data().join(path);
            match bytes {
                Some(bytes) => {
                    fs::create_dir_all(to.parent().unwrap()).unwrap();
                    fs::write(to, bytes).unwrap();
                }
                None => fs::create_dir_all(to).unwrap(),
            }
        }
        copy
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).ok();
    }
}

struct Joined {
    accounts: AccountDbPool<AccountUuid>,
    full: PathBuf,
}

impl Joined {
    fn lease<'a>(
        &self,
        lease: impl FnOnce() -> Result<inkfold_tenancy::Lease<'a, AccountUuid>, Error>,
    ) -> Result<Lease<'a>, LeaseError> {
        if self.full.exists() {
            return Err(LeaseError::NoSpace);
        }
        match lease() {
            Ok(lease) => Ok(Lease::new(lease)),
            Err(Error::Busy) => Err(LeaseError::Busy),
            Err(Error::NoDatabase) => Err(LeaseError::NoDatabase),
            Err(Error::NoSpace) => Err(LeaseError::NoSpace),
            Err(_) => Err(LeaseError::Failed),
        }
    }
}

impl Databases for Joined {
    fn writer(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        self.lease(|| self.accounts.writer(&a, WAIT))
    }

    fn reader(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        self.lease(|| self.accounts.reader(&a, WAIT))
    }
}

/// The one store of a data directory in this process.
pub fn open(dir: &Dir) -> Arc<AccountStore> {
    let data = dir.data();
    let root = data.clone();
    let started = Instant::now();
    let accounts = AccountDbPool::new(
        8192,
        move |a: &AccountUuid| database_path(&root, *a),
        move || started.elapsed(),
    );
    let joined = Joined {
        accounts: accounts.unwrap(),
        full: dir.0.join(FULL),
    };
    AccountStore::new(&data, joined).unwrap()
}

/// An account with both mailboxes and this quota.
pub fn create(dir: &Dir, store: &Arc<AccountStore>, a: [u8; 16], limit: i64) {
    let database = database_path(&dir.data(), AccountUuid(a));
    fs::create_dir_all(database.parent().unwrap()).unwrap();
    let create = CreateAccount::made_by_vault_core(Arc::clone(store));
    assert_eq!(create.create(AccountUuid(a), limit), Created::Made);
    let handle = handle(store, a);
    assert_eq!(handle.add_mailbox(Role::Inbox, b"name"), Ok(1));
    assert_eq!(handle.add_mailbox(Role::Junk, b"name"), Ok(2));
}

fn handle(store: &Arc<AccountStore>, a: [u8; 16]) -> AccountHandle {
    let a = AccountUuid(a);
    let auth = AuthContext::made_by_vault_core(a);
    store.account(a, &auth).ok().unwrap()
}

/// What an account holds of one message.
pub struct Held {
    pub message: Message,
    pub body: Vec<u8>,
}

/// Every message of an account, and `used_bytes`.
pub fn messages(store: &Arc<AccountStore>, a: [u8; 16]) -> (Vec<Held>, i64) {
    let handle = handle(store, a);
    let most = NonZeroUsize::new(1000).unwrap();
    let changes = handle.changes(ItemType::EncryptedEmail, 0, most);
    let rows = changes.ok().unwrap().rows;
    let held = rows.iter().map(|row| {
        let message = handle.message(row.item_id).ok().unwrap();
        let mut body = Vec::new();
        let mut file = handle.body(row.item_id).ok().unwrap();
        file.read_to_end(&mut body).unwrap();
        Held { message, body }
    });
    let held = held.collect();
    (held, handle.usage().ok().unwrap().used)
}

/// Every file below a directory with its bytes, and every directory without any.
pub fn tree(root: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    let mut found = BTreeMap::new();
    let mut directories = vec![root.to_owned()];
    while let Some(directory) = directories.pop() {
        for entry in fs::read_dir(&directory).unwrap() {
            let path = entry.unwrap().path();
            let below = path.strip_prefix(root).unwrap().to_owned();
            if path.is_dir() {
                found.insert(below, None);
                directories.push(path);
            } else {
                found.insert(below, Some(fs::read(&path).unwrap()));
            }
        }
    }
    found
}
