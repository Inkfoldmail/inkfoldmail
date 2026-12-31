//! The pool of account databases: at most 128 open, each with one writer and up to two readers (B5.5).

use std::collections::HashMap;
use std::fmt;
use std::hash::Hash;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rusqlite::Connection;

use crate::Error;
use crate::open::{in_force, open_database, open_reader};

/// The most accounts that are open at once (B5.5).
const ACCOUNTS: usize = 128;
/// The most readers of one account (B5.5).
const READERS: usize = 2;
/// How long an account stays open without a lease (B5.5).
const IDLE: Duration = Duration::from_mins(10);
/// The lowest limit on open files that the pool accepts (B5.5).
const FILE_LIMIT: u64 = 8192;

/// A connection, with the busy timeout in milliseconds that it had when the pool opened it.
type Pooled = (Connection, i64);

/// Opens account databases when they are first needed and keeps the number of open ones bounded.
///
/// `K` names an account. The pool holds each open account under its key, and never shows a key.
pub struct AccountDbPool<K> {
    path: Box<dyn Fn(&K) -> PathBuf + Send + Sync>,
    now: Box<dyn Fn() -> Duration + Send + Sync>,
    /// Never held while a database is opened, rolled back, checkpointed or closed.
    table: Mutex<Table<K>>,
    /// Notified after every change of the table that a waiting caller could profit from.
    changed: Condvar,
}

/// What [`AccountDbPool::close_idle`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdleClosed {
    /// The accounts that this call closed.
    pub accounts: usize,
    /// The accounts closed since the last call, those that made room for another one included, whose
    /// checkpoint did not finish. Their last changes may still be in the WAL file, where `SQLite` finds
    /// them at the next open.
    pub not_checkpointed: usize,
}

struct Table<K> {
    accounts: HashMap<K, Account>,
    not_checkpointed: usize,
}

struct Account {
    state: State,
    idle: Idle,
    writer_out: bool,
    readers_out: usize,
    /// When the last lease ended. Without meaning while there is one.
    last_used: Duration,
}

/// The connections of an account that no lease holds. The readers come first, so that they are dropped
/// first: the last connection to close moves the WAL into the database, and a reader cannot.
#[derive(Default)]
struct Idle {
    readers: Vec<Pooled>,
    writer: Option<Pooled>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Open,
    /// Being opened, or closed for being idle. It fills a place.
    Moving,
    /// Being closed to make room. The account that takes its place is in the table already.
    Replaced,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Writer,
    Reader,
}

/// What a caller has got, with the table marked accordingly.
enum Claim<K> {
    Connection(Pooled),
    /// A place among the connections of an open account.
    NewConnection,
    /// A place among the accounts, once the given one is closed.
    NewAccount(Option<(K, Idle)>),
}

impl<K: Clone + Eq + Hash> AccountDbPool<K> {
    /// `file_limit` is the limit on open files in force for this process (`RLIMIT_NOFILE`). `path` gives the
    /// absolute path of an account's database. `now` is a clock that never goes back and counts the time that
    /// the machine sleeps.
    ///
    /// # Errors
    ///
    /// [`Error::FileLimit`] if the limit is below 8,192.
    pub fn new(
        file_limit: u64,
        path: impl Fn(&K) -> PathBuf + Send + Sync + 'static,
        now: impl Fn() -> Duration + Send + Sync + 'static,
    ) -> Result<Self, Error> {
        if file_limit < FILE_LIMIT {
            return Err(Error::FileLimit);
        }
        Ok(Self {
            path: Box::new(path),
            now: Box::new(now),
            table: Mutex::new(Table {
                accounts: HashMap::new(),
                not_checkpointed: 0,
            }),
            changed: Condvar::new(),
        })
    }

    /// Leases the only writer of an account. If it is taken, if 128 other accounts have a lease, or if the
    /// account is just being opened or closed, the call waits up to `wait`. Opening a database comes on top
    /// of that time.
    ///
    /// # Errors
    ///
    /// [`Error::Busy`] after `wait`, or why the database could not be opened, as in [`crate::open_database`].
    pub fn writer(&self, key: &K, wait: Duration) -> Result<Lease<'_, K>, Error> {
        self.lease(key, Kind::Writer, wait)
    }

    /// Leases one of the two readers of an account, as [`Self::writer`] does. A write through it is an error.
    ///
    /// # Errors
    ///
    /// As [`Self::writer`].
    pub fn reader(&self, key: &K, wait: Duration) -> Result<Lease<'_, K>, Error> {
        self.lease(key, Kind::Reader, wait)
    }

    /// Closes every account that has had no lease for 10 minutes. The owner of the pool calls this from time
    /// to time.
    pub fn close_idle(&self) -> IdleClosed {
        let now = (self.now)();
        let mut accounts = 0;
        // One at a time, so that the others stay usable meanwhile.
        loop {
            // A statement of its own, or the lock would last until the end of the round.
            let taken = self.table().take_idle(now);
            let Some((key, idle)) = taken else { break };
            self.close(&key, idle);
            accounts += 1;
        }
        IdleClosed {
            accounts,
            not_checkpointed: std::mem::take(&mut self.table().not_checkpointed),
        }
    }

    fn lease(&self, key: &K, kind: Kind, wait: Duration) -> Result<Lease<'_, K>, Error> {
        // Before the claim: these are the caller's code, and a panic there must not leave a mark behind.
        let own_key = key.clone();
        let path = (self.path)(key);
        let now = (self.now)();

        let mut claim = None;
        let waited = self
            .changed
            .wait_timeout_while(self.table(), wait, |table| {
                claim = table.claim(key, kind, now);
                claim.is_none()
            });
        // The lock ends here.
        drop(waited);

        let (conn, busy_timeout) = match claim.ok_or(Error::Busy)? {
            Claim::Connection(pooled) => pooled,
            Claim::NewConnection => match connect(&path, kind) {
                Ok(pooled) => pooled,
                Err(error) => {
                    self.give_back(key, kind, None);
                    return Err(error);
                }
            },
            Claim::NewAccount(replaced) => {
                if let Some((replaced, idle)) = replaced {
                    self.close(&replaced, idle);
                }
                self.open_account(key, &path, kind)?
            }
        };
        Ok(Lease {
            pool: self,
            key: own_key,
            kind,
            conn,
            busy_timeout,
        })
    }

    /// Opens an account that is in the table as [`State::Moving`]. The writer always opens, also for a
    /// reader: it puts the file in WAL mode, which a reader cannot, and the checkpoint at the end needs it.
    fn open_account(&self, key: &K, path: &Path, kind: Kind) -> Result<Pooled, Error> {
        let opened = connect(path, Kind::Writer).and_then(|writer| match kind {
            Kind::Writer => Ok((writer, None)),
            Kind::Reader => connect(path, Kind::Reader).map(|reader| (reader, Some(writer))),
        });
        let mut table = self.table();
        let leased = match opened {
            Ok((leased, writer)) => {
                if let Some(account) = table.accounts.get_mut(key) {
                    account.state = State::Open;
                    account.idle.writer = writer;
                }
                Ok(leased)
            }
            Err(error) => {
                table.accounts.remove(key);
                Err(error)
            }
        };
        drop(table);
        self.changed.notify_all();
        leased
    }

    /// Closes an account whose connections were taken out of the table, and takes it off the table.
    fn close(&self, key: &K, idle: Idle) {
        let checkpointed = checkpoint_and_close(idle);
        let mut table = self.table();
        table.accounts.remove(key);
        table.not_checkpointed += usize::from(!checkpointed);
        drop(table);
        self.changed.notify_all();
    }
}

impl<K> AccountDbPool<K> {
    /// No code of a caller runs under the lock but `K`'s own `Hash`, `Eq` and `Clone`, so a poisoned table is
    /// as good as any.
    fn table(&self) -> MutexGuard<'_, Table<K>> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl<K: Eq + Hash> AccountDbPool<K> {
    /// Whether the account is being opened or closed just now.
    #[cfg(test)]
    pub(crate) fn is_moving(&self, key: &K) -> bool {
        let table = self.table();
        let account = table.accounts.get(key);
        account.is_some_and(|account| account.state != State::Open)
    }

    /// Ends a lease, or a claim that came to nothing.
    fn give_back(&self, key: &K, kind: Kind, conn: Option<Pooled>) {
        let now = (self.now)();
        if let Some(account) = self.table().accounts.get_mut(key) {
            account.last_used = now;
            match kind {
                Kind::Writer => {
                    account.writer_out = false;
                    account.idle.writer = conn;
                }
                Kind::Reader => {
                    account.readers_out -= 1;
                    account.idle.readers.extend(conn);
                }
            }
        }
        self.changed.notify_all();
    }
}

impl<K: Clone + Eq + Hash> Table<K> {
    /// Takes what the caller asks for, or gives `None` if the caller has to wait for it.
    fn claim(&mut self, key: &K, kind: Kind, now: Duration) -> Option<Claim<K>> {
        if let Some(account) = self.accounts.get_mut(key) {
            return account.claim(kind);
        }
        // Before an account is marked to make room: a panic in `clone` must not leave that mark behind.
        let own_key = key.clone();
        let filled = self
            .accounts
            .values()
            .filter(|account| account.state != State::Replaced)
            .count();
        let replaced = if filled < ACCOUNTS {
            None
        } else {
            Some(self.take_least_recent(State::Replaced, |_| true)?)
        };
        let account = Account {
            state: State::Moving,
            idle: Idle::default(),
            writer_out: kind == Kind::Writer,
            readers_out: usize::from(kind == Kind::Reader),
            last_used: now,
        };
        self.accounts.insert(own_key, account);
        Some(Claim::NewAccount(replaced))
    }

    fn take_idle(&mut self, now: Duration) -> Option<(K, Idle)> {
        self.take_least_recent(State::Moving, |account| {
            now.saturating_sub(account.last_used) >= IDLE
        })
    }

    /// Takes the connections of the least recently used account that has no lease, if there is one and it is
    /// `due`, and marks it.
    fn take_least_recent(
        &mut self,
        mark: State,
        due: impl Fn(&Account) -> bool,
    ) -> Option<(K, Idle)> {
        let (key, account) = self
            .accounts
            .iter_mut()
            .filter(|(_, account)| account.unused() && due(account))
            .min_by_key(|(_, account)| account.last_used)?;
        // Before the mark, as in `claim`.
        let key = key.clone();
        account.state = mark;
        Some((key, std::mem::take(&mut account.idle)))
    }
}

impl Account {
    fn unused(&self) -> bool {
        self.state == State::Open && !self.writer_out && self.readers_out == 0
    }

    fn claim<K>(&mut self, kind: Kind) -> Option<Claim<K>> {
        if self.state != State::Open {
            return None;
        }
        let idle = match kind {
            Kind::Writer if self.writer_out => return None,
            Kind::Writer => {
                self.writer_out = true;
                self.idle.writer.take()
            }
            Kind::Reader if self.readers_out == READERS => return None,
            Kind::Reader => {
                self.readers_out += 1;
                self.idle.readers.pop()
            }
        };
        Some(idle.map_or(Claim::NewConnection, Claim::Connection))
    }
}

fn connect(path: &Path, kind: Kind) -> Result<Pooled, Error> {
    let conn = match kind {
        Kind::Writer => open_database(path),
        Kind::Reader => open_reader(path),
    }?;
    let busy_timeout = conn.pragma_query_value(None, "busy_timeout", |row| row.get(0))?;
    Ok((conn, busy_timeout))
}

/// True if the whole WAL went into the database. The account is closed either way.
fn checkpoint_and_close(idle: Idle) -> bool {
    drop(idle.readers);
    // There is no writer if the last one could not be used again.
    idle.writer.is_some_and(|(writer, _)| {
        let blocked = writer.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
            row.get::<_, bool>(0)
        });
        blocked == Ok(false)
    })
}

/// A connection of its own for one caller, until it is dropped. A transaction left open is rolled back then.
///
/// It gives the connection by shared reference only: a caller that could move it out could swap the
/// connections of two leases. Its method `unchecked_transaction()` starts a transaction.
///
/// The pool sets the busy timeout back to the value of the fresh connection when a connection returns.
///
/// The bound on open files counts what the pool opens. A caller must not `ATTACH` another database. The next
/// lease does not get it, but nothing stops this one from writing to another account through it.
///
/// A connection that comes back with a temporary object, or with `ignore_check_constraints` on, is closed. The
/// pool does not look at everything: the next lease can get what this one left, such as another pragma. So the
/// layer above has a duty: no SQL from outside reaches a lease, and no code that holds a lease creates temporary
/// objects or sets pragmas.
pub struct Lease<'a, K: Eq + Hash> {
    pool: &'a AccountDbPool<K>,
    key: K,
    kind: Kind,
    conn: Connection,
    /// The value of the fresh connection, not what the holder has set.
    busy_timeout: i64,
}

impl<K: Eq + Hash> Deref for Lease<'_, K> {
    type Target = Connection;

    fn deref(&self) -> &Connection {
        &self.conn
    }
}

impl<K: Eq + Hash> fmt::Debug for Lease<'_, K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Lease")
    }
}

impl<K: Eq + Hash> Drop for Lease<'_, K> {
    fn drop(&mut self) {
        // `drop` cannot move a field out, and an `Option` would make `deref` able to fail. So an empty
        // database in memory, which opens no file, takes the place of the connection.
        let conn = Connection::open_in_memory()
            .ok()
            .map(|empty| std::mem::replace(&mut self.conn, empty))
            .and_then(|conn| ready_for_next(conn, self.busy_timeout))
            .map(|conn| (conn, self.busy_timeout));
        self.pool.give_back(&self.key, self.kind, conn);
    }
}

/// Rolls back what the caller left open and sets the busy timeout back. Closes the connection if either fails,
/// or if the caller left it in a state that the next one must not get.
fn ready_for_next(conn: Connection, busy_timeout: i64) -> Option<Connection> {
    ready_after(conn, busy_timeout, "ROLLBACK")
}

/// [`ready_for_next`] with the statement that rolls back as a parameter, so that a test can make it fail.
pub(crate) fn ready_after(
    conn: Connection,
    busy_timeout: i64,
    roll_back: &str,
) -> Option<Connection> {
    let rolled_back = conn.is_autocommit() || conn.execute_batch(roll_back).is_ok();
    (rolled_back
        && conn
            .pragma_update(None, "busy_timeout", busy_timeout)
            .is_ok()
        && in_force(&conn).is_ok()
        && as_opened(&conn) == Ok(true))
    .then_some(conn)
}

/// Whether no other database is attached, the writer may still write, the connection gives up its locks, and it
/// holds nothing that the store refuses: a temporary object, or `ignore_check_constraints`.
fn as_opened(conn: &Connection) -> rusqlite::Result<bool> {
    let mut attached = false;
    conn.pragma_query(None, "database_list", |row| {
        let name: String = row.get(1)?;
        attached |= name != "main" && name != "temp";
        Ok(())
    })?;
    let query_only: bool = conn.pragma_query_value(None, "query_only", |row| row.get(0))?;
    // With the name: without it, SQLite tells the default for databases attached later.
    let locking: String =
        conn.pragma_query_value(Some("main"), "locking_mode", |row| row.get(0))?;
    let ignores_checks: bool =
        conn.pragma_query_value(None, "ignore_check_constraints", |row| row.get(0))?;
    let nothing_temporary: bool = conn.query_row(
        "SELECT NOT EXISTS(SELECT 1 FROM sqlite_temp_schema)",
        [],
        |row| row.get(0),
    )?;
    Ok(!attached && !query_only && locking == "normal" && !ignores_checks && nothing_temporary)
}
