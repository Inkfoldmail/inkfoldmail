//! *Create* (SCR-038, decision 6): makes the database of a new account, or goes on with one that a crash left
//! half made.

use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::{Mutex, PoisonError};

use rusqlite::{Connection, OpenFlags};

use super::{AccountStore, Step};
use crate::names::{AccountPaths, database_path};
use crate::{AccountUuid, StoreError};

/// The length of the header that every `SQLite` database starts with. A shorter file is none.
const HEADER: u64 = 100;

/// Held for a whole *create*, so that none removes the file that another one has just made.
static CREATING: Mutex<()> = Mutex::new(());

/// Every result of a creation. After [`NoSpace`](Self::NoSpace) and [`Failed`](Self::Failed) it can be tried
/// again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Created {
    /// The tables and the limit are on the disk.
    Made,
    /// There is a database, or there are blobs, which may belong to a database that was lost. No table, no row
    /// and no version was changed.
    ExistsAlready,
    /// The account has no directory. The store does not make it.
    NoSuchAccount,
    NoSpace,
    Failed,
}

impl From<StoreError> for Created {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::DatabaseInUse => Self::ExistsAlready,
            StoreError::NoSuchAccount => Self::NoSuchAccount,
            StoreError::NoSpace => Self::NoSpace,
            _ => Self::Failed,
        }
    }
}

impl AccountStore {
    /// `limit` is the quota of the account in bytes. A negative one is a failure, and nothing is written.
    pub(crate) fn create(&self, a: AccountUuid, limit: i64) -> Created {
        if limit < 0 {
            return Created::Failed;
        }
        self.try_create(a, limit)
            .map_or_else(Created::from, |()| Created::Made)
    }

    fn try_create(&self, a: AccountUuid, limit: i64) -> Result<(), StoreError> {
        let _creating = CREATING.lock().unwrap_or_else(PoisonError::into_inner);
        let holds_a_blob = self.blobs.holds_a_blob(a)?;
        let path = database_path(&self.data, a);
        let is_database = is_database(&path)?;
        if holds_a_blob {
            if is_database {
                let lease = self.checked_writer(a)?;
                self.settle(a, &lease.0)?;
            }
            return Err(StoreError::DatabaseInUse);
        }
        if !is_database {
            // What was known of it was known of the file that is gone.
            self.unsettle(a);
            self.make_file(&path)?;
        }
        // Also for a file that was there: whoever made it may have died before this.
        self.step(Step::SyncName, None)?;
        File::open(AccountPaths::new(&self.data, a).account)?.sync_all()?;
        self.make_tables_in_steps(a, limit, &mut |conn| {
            self.step(Step::Tables, Some(conn)).ok();
        })
    }

    /// Puts an empty database in the place of a file that is missing or too short to be one.
    fn make_file(&self, path: &Path) -> Result<(), StoreError> {
        // The log first: an old one must never stand beside the new file, whose rows it would become.
        for name in ["account.db-wal", "account.db-shm", "account.db"] {
            self.step(Step::DropFile, None)?;
            match fs::remove_file(path.with_file_name(name)) {
                Err(error) if error.kind() != ErrorKind::NotFound => return Err(error.into()),
                _ => {}
            }
        }
        self.step(Step::MakeFile, None)?;
        // Closed at once: closing it while SQLite has the file open would drop SQLite's locks.
        drop(
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)?,
        );
        self.step(Step::StartLog, None)?;
        // The pool opens only a file that is a database, and this makes it one.
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(path, flags)?;
        // Whether it took is for the check of the next connection to say.
        conn.query_row("PRAGMA journal_mode=WAL", [], |_| Ok(()))?;
        Ok(())
    }
}

/// Whether the file is there and long enough. It is looked at and not opened.
fn is_database(path: &Path) -> Result<bool, StoreError> {
    match fs::symlink_metadata(path) {
        // A link, also one that leads nowhere: the database may be on a disk that is not mounted.
        Ok(found) if !found.is_file() => Err(StoreError::Disk(ErrorKind::InvalidInput)),
        Ok(found) => Ok(found.len() >= HEADER),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}
