//! `system.db`: whose a device is, what its account may do, and the one write that a reused refresh token
//! needs (SCR-063, card T32c1).
//!
//! No caller gets a connection, and no function takes SQL, a login name or an account id.

use std::fmt::{self, Write as _};
use std::fs;
use std::io::ErrorKind;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};

use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags, Transaction, TransactionBehavior, ffi};

use crate::open::{absolute, open_reader, remove};
use crate::{Error, Migration, migrate};

#[cfg(test)]
mod tests;

/// `migration.db` of this file (SCR-063, Change 1).
const DB: &str = "system";
const MIGRATIONS: [Migration<'static>; 1] = [Migration {
    version: 1,
    sql: include_str!("system/001.sql"),
}];

/// The id of a device. It has no `Debug`, so that no log line shows one.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DeviceId(pub [u8; 16]);

/// The id of an account. It has no `Debug`, so that no log line shows one.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AccountId(pub [u8; 16]);

/// `account.role`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Owner,
    Admin,
    Member,
}

/// `account.state`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountState {
    Invited,
    Active,
    Suspended,
    Offboarding,
    Deleted,
}

/// What `system.db` knows of a device.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Device {
    pub account: AccountId,
    pub revoked: bool,
    pub state: AccountState,
    pub role: Role,
}

/// A device whose refresh token was reused. Only `vault-core` may name this type; `xtask/layers.txt` holds
/// that. So nothing here may hand one out or convert an id into one: a caller could then do without the name.
pub struct ReusedDevice(DeviceId);

impl ReusedDevice {
    /// `device` is the device whose registered key has signed the request, and to which the vault has found
    /// the reused token to belong. An id that a request only claims is never passed.
    #[must_use]
    pub fn new(device: DeviceId) -> Self {
        Self(device)
    }
}

/// What [`SystemDb::revoke`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Revoked {
    /// This call has revoked the device.
    Now,
    /// It was revoked before.
    Already,
    NoSuchDevice,
}

/// Why a call failed. Neither variant carries a path, an id or a stored value (INV-7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SystemError {
    /// The database could not be opened, read or written.
    Database(Error),
    /// The process may read the database and not write it, or not its `-wal` or `-shm`, so it could not revoke a
    /// device. A `-wal` is never deleted as a repair: it can hold the newest revocations.
    ReadOnly,
    /// A row holds an id that is no BLOB of 16 bytes, an unknown role or state, or a device of no account.
    DamagedRow,
    /// [`look`] found tables, and no version of `system.db` logged: the file is another database.
    OtherDatabase,
}

impl fmt::Display for SystemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Database(error) => error.fmt(f),
            Self::ReadOnly => f.write_str("the system database cannot be written"),
            Self::DamagedRow => f.write_str("a row of the system database is damaged"),
            Self::OtherDatabase => f.write_str("the file is not a system database"),
        }
    }
}

impl std::error::Error for SystemError {}

impl From<Error> for SystemError {
    fn from(error: Error) -> Self {
        Self::Database(error)
    }
}

impl From<rusqlite::Error> for SystemError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Database(error.into())
    }
}

/// The open system database, for all threads of `vault-core`.
pub struct SystemDb {
    /// Before the writer, so that it closes first: the last connection to close moves the WAL into the
    /// database, and a reader cannot.
    reader: Mutex<Connection>,
    writer: Mutex<Connection>,
}

impl SystemDb {
    /// Opens the database, which must exist, and brings it up to the newest version. `vault-core` calls this
    /// at its start. `now` is the time in seconds since 1970, for the log of migrations.
    ///
    /// A file that was never made whole counts as missing and gets no tables: one that is empty, or in which
    /// no version of `system.db` is logged. So a lost database is an error and does not come back empty. The
    /// file of another database can change all the same: one in rollback mode is switched to WAL before it is
    /// refused.
    ///
    /// What another process left in the log is on disk before this returns, so that [`Self::revoke`] can answer
    /// [`Revoked::Already`] without a write.
    ///
    /// One damaged row does not stop the vault: see [`Self::damaged_ids`].
    ///
    /// # Errors
    ///
    /// [`Error::NoDatabase`]; [`SystemError::ReadOnly`]; [`Error::DatabaseNewer`]; [`Error::Sqlite`] with the
    /// code for "busy" (5) if another connection keeps the log in use for 5 seconds, or at once if another
    /// checkpoint runs at that moment, as when two processes open the database together; or another failure of
    /// [`crate::open_database`] or [`migrate`].
    pub fn open(path: &Path, now: i64) -> Result<Self, SystemError> {
        let writer = crate::open_database(path)?;
        // SQLite falls back to reading if it may not write, and reports nothing.
        if writer.is_readonly("main")? {
            return Err(SystemError::ReadOnly);
        }
        if !was_made(&writer)? {
            return Err(Error::NoDatabase.into());
        }
        check_writable(&writer)?;
        migrate(&writer, DB, now, &MIGRATIONS)?;
        settle(&writer)?;
        Self::with_reader(writer, path)
    }

    /// Makes the database, which must not exist, and opens it. If that fails, the file is removed again. A
    /// crash in this call can leave a file that [`Self::open`] refuses as missing; somebody has to remove it.
    ///
    /// # Errors
    ///
    /// [`Error::DatabaseExists`], or another failure of [`crate::create_database`] or [`migrate`].
    pub fn create(path: &Path, now: i64) -> Result<Self, SystemError> {
        Self::create_with(path, now, &MIGRATIONS)
    }

    fn create_with(path: &Path, now: i64, list: &[Migration<'_>]) -> Result<Self, SystemError> {
        let writer = crate::create_database(path)?;
        // A failure closes the writer before the file goes, and with it the WAL.
        let made = match migrate(&writer, DB, now, list) {
            Ok(()) => Self::with_reader(writer, path),
            Err(error) => {
                drop(writer);
                Err(error.into())
            }
        };
        if made.is_err() {
            remove(path);
        }
        made
    }

    fn with_reader(writer: Connection, path: &Path) -> Result<Self, SystemError> {
        Ok(Self {
            reader: Mutex::new(open_reader(path)?),
            writer: Mutex::new(writer),
        })
    }

    /// How many stored ids are no BLOB of 16 bytes. The vault writes no other, so more than 0 means damage or
    /// a change from outside (SCR-063, Change 1). The tables take such a row; [`Self::device`] never gives it
    /// out. `vault-core` reports the number at its start, and `inkfoldmail doctor` does. It reads every row.
    ///
    /// # Errors
    ///
    /// A failure of `SQLite`.
    pub fn damaged_ids(&self) -> Result<u32, SystemError> {
        count_damaged_ids(&lock(&self.reader))
    }

    /// Whose the device is, whether it is revoked, and the state and role of its account, all of one moment.
    /// None if there is no such device.
    ///
    /// # Errors
    ///
    /// [`SystemError::DamagedRow`], or a failure of `SQLite`. Neither may be taken for an active account.
    pub fn device(&self, DeviceId(id): DeviceId) -> Result<Option<Device>, SystemError> {
        let reader = lock(&self.reader);
        // The outer join tells a device without its account from no device.
        let mut statement = reader.prepare(
            "SELECT d.account_uuid, d.revoked IS NOT 0, a.state, a.role FROM main.device_index AS d \
             LEFT JOIN main.account AS a ON a.uuid=d.account_uuid WHERE d.device_id=?1",
        )?;
        let mut rows = statement.query([id])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        Ok(Some(Device {
            account: account(row.get_ref(0)?)?,
            revoked: row.get(1)?,
            state: state(row.get_ref(2)?)?,
            role: role(row.get_ref(3)?)?,
        }))
    }

    /// Revokes a device whose refresh token was reused (B5.7). The revocation is on disk before this returns,
    /// and [`Self::device`] shows it from then on. Called again, it changes nothing.
    ///
    /// This is system-scope code. It can set `device_index.revoked` to 1 and do nothing else: it takes no
    /// account, never sets it back and gives no row out. `vault-core` calls it for one reason only, a reused
    /// refresh token. There is no caller at that moment: a refresh carries no access token, and the check of
    /// the request gives *reused* in place of one. No code that has a caller, a JMAP method included, may
    /// name [`ReusedDevice`] (SCR-063, Change 2). A member who revokes a device of their own comes another
    /// way, which is not built yet (card T32, OP-14).
    ///
    /// # Errors
    ///
    /// A failure of `SQLite`. The device may or may not be revoked then; the call can be repeated.
    pub fn revoke(&self, device: ReusedDevice) -> Result<Revoked, SystemError> {
        self.revoke_in_steps(device, &mut || {})
    }

    /// `step` is called between the steps, for the crash test.
    fn revoke_in_steps(
        &self,
        ReusedDevice(DeviceId(id)): ReusedDevice,
        step: &mut dyn FnMut(),
    ) -> Result<Revoked, SystemError> {
        let mut writer = lock(&self.writer);
        let transaction = Transaction::new(&mut writer, TransactionBehavior::Immediate)?;
        step();
        let changed = transaction.execute(
            "UPDATE main.device_index SET revoked=1 WHERE device_id=?1 AND revoked IS 0",
            [id],
        )?;
        let known: bool = transaction.query_row(
            "SELECT EXISTS(SELECT 1 FROM main.device_index WHERE device_id=?1)",
            [id],
            |row| row.get(0),
        )?;
        step();
        transaction.commit()?;
        step();
        Ok(match (changed, known) {
            (0, false) => Revoked::NoSuchDevice,
            (0, true) => Revoked::Already,
            _ => Revoked::Now,
        })
    }
}

/// What [`look`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Look {
    /// The newest version of `system.db` that is logged in the file. It can be older than this program's.
    pub version: u32,
    /// As [`SystemDb::damaged_ids`].
    pub damaged_ids: u32,
}

/// Looks at the database for `inkfoldmail doctor` and changes no file: it does not migrate, does not
/// checkpoint, and makes no `-wal` or `-shm`. The vault may be running, in another process: in the process of
/// an open [`SystemDb`] the two share one index, and this call can change the bytes of the `-shm`.
///
/// One exception: if the vault stops between the search for the `-shm` and the open, `SQLite` leaves an empty
/// `-wal`. It holds nothing, and the next try and the next start of the vault take it for no log.
///
/// [`SystemDb::open`] does all of these. So does a connection that only reads: it makes the two files if they
/// are missing.
///
/// # Errors
///
/// [`Error::NoDatabase`] if the file is missing or holds nothing; [`SystemError::OtherDatabase`];
/// [`Error::DatabaseNewer`]; [`Error::MigrationLog`]; [`Error::Io`]; or [`Error::Sqlite`], with the code for
/// "cannot open" (14) also for a log without its `-shm`, which nobody can read without making one, and "busy"
/// (5) if the files changed at each try.
pub fn look(path: &Path) -> Result<Look, SystemError> {
    look_in_steps(path, &mut || {})
}

/// `step` is called after each try, for the test of a vault that starts meanwhile.
fn look_in_steps(path: &Path, step: &mut dyn FnMut()) -> Result<Look, SystemError> {
    absolute(path)?;
    for _ in 0..3 {
        let before = files(path);
        let [_, log, index] = before;
        match fs::metadata(path) {
            // SQLite would take a file of 0 bytes for a new database.
            Ok(file) if file.len() < 100 => return Err(Error::NoDatabase.into()),
            Err(error) if error.kind() == ErrorKind::NotFound => {
                return Err(Error::NoDatabase.into());
            }
            other => other.map_err(Error::from)?,
        };
        let shared = log.is_some() && index.is_some();
        let found = if shared {
            look_once(path, "readonly_shm=1")
        } else if log.is_some_and(|(length, _)| length > 0) {
            Err(Error::Sqlite {
                code: ffi::SQLITE_CANTOPEN,
            }
            .into())
        } else {
            // No log to read. This takes no lock, so a vault that starts now is noticed below.
            look_once(path, "immutable=1")
        };
        step();
        if (shared && found.is_ok()) || files(path) == before {
            return found;
        }
    }
    Err(Error::Sqlite {
        code: ffi::SQLITE_BUSY,
    }
    .into())
}

/// Length and time of the last change of the database, its `-wal` and its `-shm`.
fn files(path: &Path) -> [Option<(u64, Option<std::time::SystemTime>)>; 3] {
    ["", "-wal", "-shm"].map(|end| {
        let mut name = path.as_os_str().to_owned();
        name.push(end);
        let file = fs::metadata(name).ok()?;
        Some((file.len(), file.modified().ok()))
    })
}

fn look_once(path: &Path, how: &str) -> Result<Look, SystemError> {
    // The empty host name keeps the start of a path like `//data` from being read as one.
    let mut uri = String::from("file://");
    for byte in path.as_os_str().as_bytes() {
        match byte {
            b'/' | b'-' | b'_' | b'.' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' => {
                uri.push(char::from(*byte));
            }
            // Writing to a `String` does not fail.
            _ => drop(write!(uri, "%{byte:02x}")),
        }
    }
    uri.push('?');
    uri.push_str(how);
    let conn = Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.execute_batch("PRAGMA trusted_schema=OFF")?;
    // One transaction, so that all answers are of one moment.
    let conn = conn.unchecked_transaction()?;
    if !was_made(&conn)? {
        let empty: bool = conn.query_row(
            "SELECT NOT EXISTS(SELECT 1 FROM main.sqlite_schema)",
            [],
            |row| row.get(0),
        )?;
        return Err(if empty {
            Error::NoDatabase.into()
        } else {
            SystemError::OtherDatabase
        });
    }
    let (version, whole): (u32, bool) = conn.query_row(
        "SELECT max(version), min(version)=1 AND max(version)=count(*) AND count(DISTINCT version)=count(*) \
         AND min(typeof(version)='integer') FROM main.migration WHERE db=?1",
        [DB],
        |row| row.try_into(),
    )?;
    if !whole {
        return Err(Error::MigrationLog.into());
    }
    if MIGRATIONS.iter().all(|known| known.version < version) {
        return Err(Error::DatabaseNewer.into());
    }
    Ok(Look {
        version,
        damaged_ids: count_damaged_ids(&conn)?,
    })
}

fn count_damaged_ids(conn: &Connection) -> Result<u32, SystemError> {
    let count = conn.query_row(
        "SELECT count(*) FROM (SELECT device_id AS id FROM main.device_index \
         UNION ALL SELECT account_uuid FROM main.device_index UNION ALL SELECT uuid FROM main.account) \
         WHERE typeof(id)<>'blob' OR length(id)<>16",
        [],
        |row| row.get(0),
    )?;
    Ok(count)
}

/// A thread that panicked with the lock leaves no open transaction: `rusqlite` rolls it back.
fn lock(connection: &Mutex<Connection>) -> MutexGuard<'_, Connection> {
    connection.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Takes the write lock and gives it back. `SQLite` calls a connection writable by the rights of the database
/// file alone, but a write needs those of its `-wal` and `-shm` too.
fn check_writable(conn: &Connection) -> Result<(), SystemError> {
    Transaction::new_unchecked(conn, TransactionBehavior::Immediate)
        .and_then(Transaction::rollback)
        .map_err(|error| match Error::from(error) {
            // The low byte is the primary code.
            Error::Sqlite { code } if code & 0xff == ffi::SQLITE_READONLY => SystemError::ReadOnly,
            error => error.into(),
        })
}

/// Moves the log into the database and empties it, each synced. A process can die after the sync of its `COMMIT`
/// has failed; the next one sees the rows all the same, and they may not be on disk (the rule of SCR-038,
/// decision 5, for the account databases).
fn settle(conn: &Connection) -> Result<(), SystemError> {
    let busy: bool =
        conn.query_row("PRAGMA main.wal_checkpoint(TRUNCATE)", [], |row| row.get(0))?;
    if busy {
        // The pragma tells this in its row and not as an error.
        return Err(Error::Sqlite {
            code: ffi::SQLITE_BUSY,
        }
        .into());
    }
    Ok(())
}

/// Whether a version of `system.db` is logged in the file. Without this check a file that a crash left
/// without tables, or another database, would be given empty ones.
fn was_made(conn: &Connection) -> Result<bool, SystemError> {
    let table: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='table' AND name='migration')",
        [],
        |row| row.get(0),
    )?;
    Ok(table
        && conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM main.migration WHERE db=?1)",
            [DB],
            |row| row.get(0),
        )?)
}

fn account(value: ValueRef<'_>) -> Result<AccountId, SystemError> {
    match value {
        ValueRef::Blob(id) => id.try_into().map(AccountId).ok(),
        _ => None,
    }
    .ok_or(SystemError::DamagedRow)
}

fn state(value: ValueRef<'_>) -> Result<AccountState, SystemError> {
    match value {
        ValueRef::Text(b"invited") => Ok(AccountState::Invited),
        ValueRef::Text(b"active") => Ok(AccountState::Active),
        ValueRef::Text(b"suspended") => Ok(AccountState::Suspended),
        ValueRef::Text(b"offboarding") => Ok(AccountState::Offboarding),
        ValueRef::Text(b"deleted") => Ok(AccountState::Deleted),
        _ => Err(SystemError::DamagedRow),
    }
}

fn role(value: ValueRef<'_>) -> Result<Role, SystemError> {
    match value {
        ValueRef::Text(b"owner") => Ok(Role::Owner),
        ValueRef::Text(b"admin") => Ok(Role::Admin),
        ValueRef::Text(b"member") => Ok(Role::Member),
        _ => Err(SystemError::DamagedRow),
    }
}
