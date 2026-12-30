//! The file `account.db`: where its connections come from, the check of each one, its tables and its version
//! (SCR-038, decision 1).

use std::collections::{BTreeSet, HashSet};
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, Transaction, TransactionBehavior};

use crate::blobs::FsBlobStore;
use crate::names::database_path;
use crate::{AccountUuid, StoreError};

mod create;
mod insert;
mod limit;
mod mailbox;
mod read;
#[cfg(test)]
mod sources;
mod submission;
mod sweep;
#[cfg(test)]
mod tests;
mod upload;

pub use create::Created;
pub use insert::{Delivery, Inserted, Role};
pub use limit::LimitSet;
pub use read::{Change, Changes, ItemType, Message, Usage};
pub use submission::{
    NewSubmission, Submission, SubmissionRefused, SubmissionSet, SubmissionSetDone,
};
pub use sweep::Sweeping;

/// The one copy of the contract. It makes the tables and the first rows of `state`.
const TABLES: &str = include_str!("../../../spec/account.sql");
/// `PRAGMA user_version` of a file with [`TABLES`].
const VERSION: i64 = 1;

/// Where the connections to the account databases come from. `vault-core` joins the pool to the store
/// with it.
///
/// A source opens only a file that is there, at [`database_path`], with the five settings of B5.5 and a busy
/// timeout. The store checks that. The source does not ask who wants the connection: the store has checked it.
pub trait Databases: Send + Sync {
    /// The only writer of an account.
    ///
    /// # Errors
    /// [`LeaseError::NoDatabase`] for a missing file or one shorter than 100 bytes, which is not changed.
    fn writer(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError>;

    /// A connection through which a write fails.
    ///
    /// # Errors
    /// As [`writer`](Self::writer).
    fn reader(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError>;
}

/// A connection for a time. Only this crate can run SQL through it.
pub struct Lease<'a>(Box<dyn Deref<Target = Connection> + 'a>);

impl<'a> Lease<'a> {
    #[must_use]
    pub fn new(connection: impl Deref<Target = Connection> + 'a) -> Self {
        Self(Box::new(connection))
    }
}

/// Why there is no connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeaseError {
    /// None became free in time.
    Busy,
    NoDatabase,
    NoSpace,
    Failed,
}

impl From<LeaseError> for StoreError {
    fn from(error: LeaseError) -> Self {
        match error {
            LeaseError::Busy => Self::Busy,
            LeaseError::NoDatabase => Self::NoSuchAccount,
            LeaseError::NoSpace => Self::NoSpace,
            LeaseError::Failed => Self::NoConnection,
        }
    }
}

/// What a call is about to do, or for [`Committed`](Self::Committed) has just done.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Checkpoint,
    Ask,
    WriteBlob,
    NameBlob,
    Begin,
    Begun,
    Email,
    Link,
    State,
    Log,
    Charge,
    Remember,
    FindBlob,
    Commit,
    Committed,
    RollBack,
    DropBlob,
    DropFile,
    MakeFile,
    StartLog,
    SyncName,
    Tables,
    Upload,
    Submission,
}

/// Hears of each step. An error of it counts as an error of that step.
type Hook = Box<dyn Fn(Step, Option<&Connection>) -> Result<(), StoreError> + Send + Sync>;

/// Why a write transaction left nothing, as far as is known.
struct Unwritten {
    why: StoreError,
    /// No row of it can be there, now or after a crash.
    undone: bool,
}

/// The data directories that have a store in this process.
static OPEN: Mutex<BTreeSet<PathBuf>> = Mutex::new(BTreeSet::new());

/// Holds the place of the one store of a data directory.
struct Only(PathBuf);

impl Only {
    fn new(data: &Path) -> Result<Self, StoreError> {
        let mut open = OPEN.lock().unwrap_or_else(PoisonError::into_inner);
        if open.insert(data.to_owned()) {
            Ok(Self(data.to_owned()))
        } else {
            Err(StoreError::SecondStore)
        }
    }
}

impl Drop for Only {
    fn drop(&mut self) {
        let mut open = OPEN.lock().unwrap_or_else(PoisonError::into_inner);
        open.remove(&self.0);
    }
}

/// The data directory without a link in its path.
fn resolved(data: &Path) -> Result<PathBuf, StoreError> {
    if data.is_absolute() {
        Ok(data.canonicalize()?)
    } else {
        Err(StoreError::RelativePath)
    }
}

/// The account databases. Every connection that the store uses comes out of here, checked. By itself it gives
/// nobody anything: [`MessageStore`](crate::MessageStore) and the four types of calls do.
///
/// A process has exactly one for a data directory, and every way into the store shares it. Only the store in
/// which a commit failed knows that the account is not settled: the sweep of a second one would delete the
/// blob, and the row that names it can come back after a crash.
pub struct AccountStore {
    /// Without a link in it, as `SQLite` names its files.
    data: PathBuf,
    databases: Box<dyn Databases>,
    blobs: FsBlobStore,
    /// The accounts in which every row that can be seen is on the disk. A process starts with none: the one
    /// before it may have died between the write and the sync of a commit (SCR-038, decision 5).
    settled: Mutex<HashSet<AccountUuid>>,
    /// `None` outside the tests of this module.
    hook: Option<Hook>,
    _only: Only,
}

impl AccountStore {
    /// `data` is the vault's `/data`.
    ///
    /// # Errors
    /// [`StoreError::SecondStore`] while there is another one for this directory in this process, also under
    /// another name. [`StoreError::RelativePath`]: the bundled `SQLite` reads a name that starts with `file:`
    /// as a URI. [`StoreError::Disk`] if the directory is not there.
    pub fn new(data: &Path, databases: impl Databases + 'static) -> Result<Arc<Self>, StoreError> {
        let data = resolved(data)?;
        let only = Only::new(&data)?;
        Ok(Arc::new(Self::on(data, databases, only)))
    }

    fn on(data: PathBuf, databases: impl Databases + 'static, only: Only) -> Self {
        Self {
            databases: Box::new(databases),
            blobs: FsBlobStore::new(data.clone()),
            data,
            settled: Mutex::default(),
            hook: None,
            _only: only,
        }
    }

    fn step(&self, step: Step, conn: Option<&Connection>) -> Result<(), StoreError> {
        self.hook.as_ref().map_or(Ok(()), |hook| hook(step, conn))
    }

    fn settled(&self) -> MutexGuard<'_, HashSet<AccountUuid>> {
        // A set is whole after every single change.
        self.settled.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn is_settled(&self, a: AccountUuid) -> bool {
        self.settled().contains(&a)
    }

    /// After a commit or a rollback that failed. The caller still holds the writer.
    fn unsettle(&self, a: AccountUuid) {
        self.settled().remove(&a);
    }

    /// Ends a transaction that changes nothing. The caller still holds the writer.
    ///
    /// # Errors
    /// If it fails, the account is not settled any more.
    fn roll_back(&self, a: AccountUuid, transaction: Transaction<'_>) -> Result<(), StoreError> {
        self.step(Step::RollBack, Some(&transaction))
            // Asks first whether a transaction is open: on a full disk SQLite has rolled back by itself.
            .and_then(|()| Ok(transaction.finish()?))
            .inspect_err(|_| self.unsettle(a))
    }

    /// `writer` is the connection of `transaction`. The caller still holds it.
    ///
    /// # Errors
    /// If it fails, the commit may have taken effect all the same, and the account is not settled any more.
    fn commit(
        &self,
        a: AccountUuid,
        writer: &Connection,
        transaction: Transaction<'_>,
    ) -> Result<(), StoreError> {
        self.step(Step::Commit, Some(&transaction))
            .and_then(|()| Ok(transaction.commit()?))
            .and_then(|()| self.step(Step::Committed, Some(writer)))
            .inspect_err(|_| self.unsettle(a))
    }

    /// Does `work` in one write transaction, which it can end without a change by giving `None`.
    ///
    /// # Errors
    /// The first failure. [`StoreError::CommitFailed`] for a `COMMIT`, whatever its reason.
    fn write<T>(
        &self,
        a: AccountUuid,
        work: impl FnOnce(&Connection) -> Result<Option<T>, StoreError>,
    ) -> Result<Option<T>, Unwritten> {
        let not_begun = |why| Unwritten { why, undone: true };
        let lease = self.writer(a).map_err(not_begun)?;
        self.step(Step::Begin, Some(&lease.0)).map_err(not_begun)?;
        let transaction = Transaction::new_unchecked(&lease.0, TransactionBehavior::Immediate)
            .map_err(|error| not_begun(error.into()))?;
        let done = self
            .step(Step::Begun, Some(&transaction))
            .and_then(|()| work(&transaction));
        match done {
            Ok(Some(done)) => match self.commit(a, &lease.0, transaction) {
                Ok(()) => Ok(Some(done)),
                Err(_) => Err(Unwritten {
                    why: StoreError::CommitFailed,
                    undone: false,
                }),
            },
            Ok(None) => {
                // If it fails, the account is not settled, and the answer stays.
                self.roll_back(a, transaction).ok();
                Ok(None)
            }
            Err(why) => Err(Unwritten {
                why,
                undone: self.roll_back(a, transaction).is_ok(),
            }),
        }
    }

    /// Brings every row that can be seen onto the disk, unless that is known already. `writer` is the only
    /// writer of the account, so no commit can fail between the checkpoint and the note of it.
    ///
    /// # Errors
    /// [`StoreError::Busy`] also while a reader keeps the log in use.
    fn settle(&self, a: AccountUuid, writer: &Connection) -> Result<(), StoreError> {
        if self.is_settled(a) {
            return Ok(());
        }
        self.step(Step::Checkpoint, Some(writer))?;
        let sql = "PRAGMA main.wal_checkpoint(TRUNCATE)";
        let busy: i64 = writer.query_row(sql, [], |row| row.get(0))?;
        if busy != 0 {
            return Err(StoreError::Busy);
        }
        self.settled().insert(a);
        Ok(())
    }

    /// The writer of the source, if it leads to the file of this account and its settings are in force.
    fn checked_writer(&self, a: AccountUuid) -> Result<Lease<'_>, StoreError> {
        let lease = self.databases.writer(a)?;
        self.check_file(a, &lease.0)?;
        check_connection(&lease.0)?;
        Ok(lease)
    }

    /// `SQLite` gives the path without links, so an account's directory that is a link to another account is
    /// refused too.
    fn check_file(&self, a: AccountUuid, conn: &Connection) -> Result<(), StoreError> {
        if conn.path().map(Path::new) == Some(&database_path(&self.data, a)) {
            Ok(())
        } else {
            Err(StoreError::WrongDatabase)
        }
    }

    /// A connection for writing to a settled database of this version.
    fn writer(&self, a: AccountUuid) -> Result<Lease<'_>, StoreError> {
        let lease = self.checked_writer(a)?;
        check_version(&lease.0)?;
        self.settle(a, &lease.0)?;
        Ok(lease)
    }

    /// A connection for reading from a settled database of this version.
    fn reader(&self, a: AccountUuid) -> Result<Lease<'_>, StoreError> {
        if !self.is_settled(a) {
            drop(self.writer(a)?);
        }
        let lease = self.databases.reader(a)?;
        self.check_file(a, &lease.0)?;
        if !lease.0.is_readonly("main")? {
            return Err(StoreError::Setting("read_only"));
        }
        check_connection(&lease.0)?;
        check_version(&lease.0)?;
        Ok(lease)
    }

    /// Makes the tables in the empty database of an account, in one transaction. `limit` is its quota in bytes.
    /// `step` gets the connection before the transaction, after each part of it and after the commit.
    ///
    /// # Errors
    /// [`StoreError::DatabaseInUse`] if the database has a version or holds anything; it is not changed. After
    /// any other error the tables may be there: a `COMMIT` that failed can still have taken effect.
    fn make_tables_in_steps(
        &self,
        a: AccountUuid,
        limit: i64,
        step: &mut dyn FnMut(&Connection),
    ) -> Result<(), StoreError> {
        let lease = self.checked_writer(a)?;
        self.settle(a, &lease.0)?;
        let made = make_tables_on(&lease.0, limit, step);
        if made.is_err() {
            // The commit may have failed, or a rollback that nobody reported.
            self.unsettle(a);
        }
        made
    }
}

fn make_tables_on(
    conn: &Connection,
    limit: i64,
    step: &mut dyn FnMut(&Connection),
) -> Result<(), StoreError> {
    step(conn);
    // Dropped without a commit, it rolls back.
    let transaction = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
    step(&transaction);
    if version(&transaction)? != 0 || holds_anything(&transaction, "main")? {
        return Err(StoreError::DatabaseInUse);
    }
    transaction.execute_batch(TABLES)?;
    step(&transaction);
    transaction.execute("INSERT INTO quota(id, limit_bytes) VALUES(1, ?1)", [limit])?;
    step(&transaction);
    transaction.pragma_update(None, "user_version", VERSION)?;
    step(&transaction);
    transaction.commit()?;
    step(conn);
    Ok(())
}

/// Only reads: whoever opened the connection made the settings, and the store changes none of them.
fn check_connection(conn: &Connection) -> Result<(), StoreError> {
    let mode: String = conn.pragma_query_value(None, "journal_mode", |row| row.get(0))?;
    if mode != "wal" {
        return Err(StoreError::Setting("journal_mode"));
    }
    for (name, wanted) in [
        ("synchronous", 2),
        ("foreign_keys", 1),
        ("secure_delete", 1),
        ("trusted_schema", 0),
        // Not one of the five of B5.5. The quota is a CHECK, and a holder can leave this on.
        ("ignore_check_constraints", 0),
    ] {
        if number(conn, name)? != wanted {
            return Err(StoreError::Setting(name));
        }
    }
    if number(conn, "busy_timeout")? <= 0 {
        return Err(StoreError::Setting("busy_timeout"));
    }
    // A temporary trigger or table left by an earlier holder would change what our statements do.
    if holds_anything(conn, "temp")? {
        return Err(StoreError::TemporaryObjects);
    }
    Ok(())
}

fn check_version(conn: &Connection) -> Result<(), StoreError> {
    match version(conn)? {
        VERSION => Ok(()),
        ..VERSION => Err(StoreError::NotMigrated),
        _ => Err(StoreError::DatabaseNewer),
    }
}

fn version(conn: &Connection) -> Result<i64, StoreError> {
    number(conn, "user_version")
}

fn number(conn: &Connection, pragma: &str) -> Result<i64, StoreError> {
    Ok(conn.pragma_query_value(None, pragma, |row| row.get(0))?)
}

/// Whole seconds since 1970-01-01 00:00 UTC, rounded down. A time before that is second 0.
fn seconds(time: SystemTime) -> i64 {
    let seconds = time
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    i64::try_from(seconds).unwrap_or(i64::MAX)
}

/// Whether the schema `main` or `temp` has a table, an index, a trigger or a view.
fn holds_anything(conn: &Connection, schema: &str) -> Result<bool, StoreError> {
    let sql = format!("SELECT EXISTS(SELECT 1 FROM {schema}.sqlite_schema)");
    Ok(conn.query_row(&sql, [], |row| row.get(0))?)
}
