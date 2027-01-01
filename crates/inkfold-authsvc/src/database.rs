//! `auth.db`, the database of `vault-auth`: the OPAQUE records, the devices' public keys, and the rules of
//! [`tokens`](crate::tokens) on disk (`scr/062-tokens-and-auth-db.md`).
//!
//! **Each event is one transaction.** It takes the write lock before it reads, reads the state again, asks the
//! rule, writes the difference, and is on disk before the answer is given. On an error the caller gives no
//! token and lets no request take effect. Nothing has changed then, unless it was the `COMMIT` itself that
//! failed; after that a client goes on as after a lost answer.
//!
//! The caller has checked the proof first. `now` is the time with which the proof was judged, as SCR-064,
//! decision 3, has it. Every call blocks, for up to 5 seconds if another connection is writing. No log line.
//! **Not reviewed by a cryptographer** (spec B6.9).

use std::fmt;
use std::fs::{self, File};
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

use inkfold_tenancy::{Migration, migrate};
use inkfold_wire::{AccountId, DeviceId, FixedBytes, write};
use rusqlite::{
    Connection, OptionalExtension, ToSql, Transaction, TransactionBehavior, ffi, params,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::login::{Confirmed, LoggedIn, Record};
use crate::opaque::RECORD_LEN;
use crate::tokens::{
    AccessToken, InvalidToken, Judgment, NoRandomness, Origin, Pair, RefreshToken, Refreshed,
    Rules, SpentChange, SpentToken, Step, TokenHash, Tokens,
};

mod enrolment;
mod sql;
#[cfg(test)]
mod tests;

pub use enrolment::{Enrolled, LatestRecovery, Recovered, Recovery};

/// `migration.db` of this file.
const DB: &str = "auth";
/// The one copy of the contract.
const MIGRATIONS: [Migration<'static>; 1] = [Migration {
    version: 1,
    sql: include_str!("../../../spec/auth.sql"),
}];

/// Why a call failed: always our fault, code 9 of SCR-064. It carries no path, id, hash or stored value (INV-7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The process may read the database and not write it, or not its `-wal` or `-shm`. A `-wal` is never
    /// deleted as a repair: it can hold the newest logouts and passwords.
    ReadOnly,
    /// Another connection kept the write lock for longer than the wait.
    Busy,
    /// A time, or the end of a token, is above 2^63 − 1.
    Time,
    /// The system gives no randomness.
    NoRandomness,
    /// The device has another key already, or is another account's. Nothing was changed.
    DeviceExists,
    /// Rows that belong together do not fit together.
    Damaged,
    /// Any other failure to open, read or write.
    Database(inkfold_tenancy::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ReadOnly => "the login database cannot be written",
            Self::Busy => "the login database is busy",
            Self::Time => "a time does not fit the login database",
            Self::NoRandomness => "the system gives no randomness",
            Self::DeviceExists => "the device exists already",
            Self::Damaged => "the login database is damaged",
            Self::Database(error) => return error.fmt(f),
        })
    }
}

impl std::error::Error for Error {}

impl From<inkfold_tenancy::Error> for Error {
    fn from(error: inkfold_tenancy::Error) -> Self {
        use inkfold_tenancy::Error::{Migration, Sqlite};
        match error {
            // The low byte is the primary code.
            Sqlite { code } | Migration { code, .. } if code & 0xff == ffi::SQLITE_READONLY => {
                Self::ReadOnly
            }
            Sqlite { code } | Migration { code, .. } if code & 0xff == ffi::SQLITE_BUSY => {
                Self::Busy
            }
            error => Self::Database(error),
        }
    }
}

impl From<rusqlite::Error> for Error {
    fn from(error: rusqlite::Error) -> Self {
        inkfold_tenancy::Error::from(error).into()
    }
}

impl From<NoRandomness> for Error {
    fn from(_: NoRandomness) -> Self {
        Self::NoRandomness
    }
}

/// What is stored of a device.
#[derive(PartialEq, Eq)]
pub struct DeviceKey {
    pub account: AccountId,
    pub pubkey: [u8; 32],
}

/// A live access token.
pub struct Access {
    pub account: AccountId,
    pub device: DeviceId,
    pub jkt: String,
    pub end: u64,
    pub origin: Origin,
    /// [`AuthDb::use_access`] would change something, so it must come before the request takes effect.
    pub first_use: bool,
}

/// The answer to a refresh.
#[must_use]
pub enum RefreshAnswer {
    Pair(Pair),
    TooOften {
        wait: u64,
    },
    /// Never made, ended, expired or of another device: code 1 of SCR-064.
    Unknown,
    /// *Spent*, and perhaps a late copy of an honest request: code 2.
    LateCopy,
    /// Code 3. A verdict and not a deed: the caller revokes the device.
    Reused,
}

/// The answer to a new password.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum PasswordChange {
    Stored,
    /// The access token has ended, or was never made: code 1 of SCR-064.
    InvalidToken,
    /// The access token is not from a login: code 6.
    NotFromLogin,
}

/// The mark `closing` of a restore was there (SCR-078, decision 3). Only [`Self::found`] makes it, so nothing
/// closes `auth.db` without a mark. Only `vault-auth` may name this type; `xtask/layers.txt` holds that.
pub struct AuthAfterRestore(PathBuf);

impl AuthAfterRestore {
    /// `Ok(None)`: nothing is named `closing` in `directory`. `Ok(Some(_))`: a plain file, by `symlink_metadata`.
    /// It removes nothing.
    ///
    /// # Errors
    /// Anything else there (a link, also a dangling one, a folder), or it cannot be looked at.
    pub fn found(directory: &Path) -> io::Result<Option<Self>> {
        let mark = directory.join("closing");
        match fs::symlink_metadata(&mark) {
            Ok(found) if found.is_file() => Ok(Some(Self(mark))),
            Ok(_) => Err(io::Error::other(
                "the mark of a restore is not a plain file",
            )),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Removes the mark and syncs its directory. **Only after [`AuthDb::close_all`] has succeeded.**
    ///
    /// # Errors
    /// The caller has no way on but to end the start.
    pub fn finish(self) -> io::Result<()> {
        fs::remove_file(&self.0)?;
        // `found` joined a name to a directory, so there is a parent.
        File::open(self.0.parent().unwrap_or(&self.0))?.sync_all()
    }
}

/// One connection to `auth.db`. A reading call does not wait for a writer on another connection, so
/// `vault-auth` opens one more for the questions that only read (SCR-064, decision 4).
pub struct AuthDb {
    conn: Connection,
    rules: Rules,
    /// Called after each step of a transaction. Does nothing outside the crash test.
    step: fn(),
}

impl AuthDb {
    /// Makes the file, which must not exist, with its tables: for `inkfoldmail init` alone. If that fails the file
    /// is removed again. After a crash in here a file can be left that neither call takes; somebody has to
    /// remove it.
    ///
    /// # Errors
    /// [`inkfold_tenancy::Error::DatabaseExists`], or another failure.
    pub fn create(path: &Path, now: u64) -> Result<(), Error> {
        Self::create_with(path, now, &MIGRATIONS)
    }

    fn create_with(path: &Path, now: u64, list: &[Migration<'_>]) -> Result<(), Error> {
        let now = time(now)?;
        let conn = inkfold_tenancy::create_database(path)?;
        let made = migrate(&conn, DB, now, list);
        // Closed before the file goes, and with it the WAL.
        drop(conn);
        if made.is_err() {
            fs::remove_file(path).ok();
        }
        Ok(made?)
    }

    /// Opens the file and brings it up to the newest version. **A file that is missing, or was never made
    /// whole, is an error and gets no tables:** an empty `auth.db` would forget every *spent* token.
    ///
    /// # Errors
    /// [`inkfold_tenancy::Error::NoDatabase`] or `DatabaseNewer`; [`Error::ReadOnly`], because every refresh
    /// and logout would fail later; [`Error::Busy`], also if another connection goes on reading; or another
    /// failure.
    pub fn open(path: &Path, rules: Rules, now: u64) -> Result<Self, Error> {
        let now = time(now)?;
        let conn = inkfold_tenancy::open_database(path)?;
        // The sandbox of `vault-auth` has no place for a temporary file (card T28d, D-1).
        conn.pragma_update(None, "temp_store", "MEMORY")?;
        // SQLite falls back to reading if it may not write, and reports nothing.
        if conn.is_readonly("main")? {
            return Err(Error::ReadOnly);
        }
        if !was_made(&conn)? {
            return Err(inkfold_tenancy::Error::NoDatabase.into());
        }
        // `is_readonly` looks at the rights of the database file alone, and a write needs those of its `-wal` too.
        Transaction::new_unchecked(&conn, TransactionBehavior::Immediate)?.rollback()?;
        migrate(&conn, DB, now, &MIGRATIONS)?;
        // Rows that a process left visible without a sync must reach the disk before anybody is answered from them.
        settle(&conn)?;
        Ok(Self {
            conn,
            rules,
            step: || {},
        })
    }

    /// # Errors
    /// A failure of the database.
    pub fn find_device(&self, device: DeviceId) -> Result<Option<DeviceKey>, Error> {
        device_key(&self.conn, device)
    }

    /// The OPAQUE record of an account as it is stored, for [`Logins::login_start`](crate::login::Logins::login_start).
    /// None also for a record that [`Self::close_all`] has closed.
    ///
    /// # Errors
    /// A failure of the database.
    pub fn record(&self, account: AccountId) -> Result<Option<Zeroizing<Vec<u8>>>, Error> {
        record(&self.conn, account)
    }

    /// Whether the account has a row for its record, **a closed one too.** For the choice between an enrolment
    /// and a recovery: a closed account keeps its recovery key and is never enrolled again, although
    /// [`Self::record`] gives none for it.
    ///
    /// # Errors
    /// A failure of the database.
    pub fn has_record(&self, account: AccountId) -> Result<bool, Error> {
        Ok(stored_record(&self.conn, account)?.is_some())
    }

    /// The access token with this hash, if it is alive. Changes nothing, so it is no use of the token.
    ///
    /// # Errors
    /// [`Error::Time`], or a failure of the database.
    pub fn find_access(&self, hash: &TokenHash, now: u64) -> Result<Option<Access>, Error> {
        let read = self.read()?;
        let tokens = holder(&read, hash, now)?;
        Ok(tokens.as_ref().and_then(|tokens| {
            let token = tokens.access(hash, now)?;
            let of_newest = |newest: RefreshToken| same(&newest.sha256, &token.pair);
            Some(Access {
                account: tokens.account,
                device: tokens.device,
                jkt: token.jkt.clone(),
                end: token.end,
                origin: token.origin,
                first_use: tokens.replaced.is_some() && tokens.newest.is_some_and(of_newest),
            })
        }))
    }

    /// What a refresh with this token would meet. Changes nothing.
    ///
    /// # Errors
    /// [`Error::Time`], or a failure of the database.
    pub fn find_refresh(
        &self,
        device: DeviceId,
        hash: &TokenHash,
        now: u64,
    ) -> Result<Judgment, Error> {
        let read = self.read()?;
        let Some((_, tokens)) = state(&read, device, now)? else {
            return Ok(Judgment::Unknown);
        };
        let spent = spent(&read, device, hash)?;
        Ok(tokens.judge(hash, spent.as_ref(), now, &self.rules))
    }

    /// Gives a device its tokens after a login. **None is *login failed*:** the record is another one than at the
    /// start of the login, or the device is gone. The [`Confirmed`] is for
    /// [`Logins::tokens_stored`](crate::login::Logins::tokens_stored).
    ///
    /// # Errors
    /// [`Error::Time`], [`Error::NoRandomness`], or a failure of the database.
    pub fn login(&mut self, login: LoggedIn, now: u64) -> Result<Option<(Pair, Confirmed)>, Error> {
        let rules = self.rules;
        let write = self.begin()?;
        let stored = record(&write.transaction, login.account())?;
        let Ok(confirmed) = login.confirm(stored.as_ref().map(|record| record.as_slice())) else {
            return Ok(None);
        };
        let pair = store_login(write, &confirmed, now, &rules)?;
        Ok(pair.map(|pair| (pair, confirmed)))
    }

    /// A refresh whose proof holds, for an active account.
    ///
    /// # Errors
    /// [`Error::Time`], [`Error::NoRandomness`], or a failure of the database.
    pub fn refresh(
        &mut self,
        device: DeviceId,
        hash: &TokenHash,
        now: u64,
    ) -> Result<RefreshAnswer, Error> {
        let rules = self.rules;
        let write = self.begin()?;
        let Some((key, old)) = state(&write.transaction, device, now)? else {
            return Ok(RefreshAnswer::Unknown);
        };
        let spent = spent(&write.transaction, device, hash)?;
        // The refresh itself has one answer for a token that is unknown and for a late copy.
        let judgment = old.judge(hash, spent.as_ref(), now, &rules);
        let jkt = thumbprint(&key.pubkey)?;
        let step = old
            .clone()
            .refresh(hash, spent.as_ref(), &jkt, now, &rules)?;
        Ok(match write.store(&old, now, step)? {
            Refreshed::Pair(pair) => RefreshAnswer::Pair(pair),
            Refreshed::TooOften { wait } => RefreshAnswer::TooOften { wait },
            Refreshed::Reused => RefreshAnswer::Reused,
            Refreshed::InvalidToken if judgment == Judgment::LateCopy => RefreshAnswer::LateCopy,
            Refreshed::InvalidToken => RefreshAnswer::Unknown,
        })
    }

    /// A request with this access token has passed row 14 of SCR-060 whole.
    ///
    /// # Errors
    /// [`Error::Time`], or a failure of the database.
    pub fn use_access(
        &mut self,
        hash: &TokenHash,
        now: u64,
    ) -> Result<Result<(), InvalidToken>, Error> {
        self.with_access(hash, now, Tokens::use_access)
    }

    /// Ends every live token of the device that has this access token. The *spent* ones stay (SCR-091).
    ///
    /// # Errors
    /// [`Error::Time`], or a failure of the database.
    pub fn log_out(
        &mut self,
        hash: &TokenHash,
        now: u64,
    ) -> Result<Result<(), InvalidToken>, Error> {
        self.with_access(hash, now, Tokens::logout)
    }

    /// Stores the new record of the account that has this access token, if the token is alive and from a login.
    /// The tokens of the account live on, and none counts as one from a login any more. **A login that started
    /// with the old record gets no tokens:** see [`Self::login`].
    ///
    /// # Errors
    /// [`Error::Time`], [`Error::Damaged`] if the account has no record, or a failure of the database.
    pub fn change_password(
        &mut self,
        hash: &TokenHash,
        record: &Record,
        now: u64,
    ) -> Result<PasswordChange, Error> {
        let write = self.begin()?;
        let Some(tokens) = holder(&write.transaction, hash, now)? else {
            return Ok(PasswordChange::InvalidToken);
        };
        match tokens.access(hash, now).map(|token| token.origin) {
            None => return Ok(PasswordChange::InvalidToken),
            Some(Origin::Refresh) => return Ok(PasswordChange::NotFromLogin),
            Some(Origin::Login) => {}
        }
        let account = tokens.account.0;
        write.run_on_one(
            sql::REPLACE_RECORD,
            params![account, record.as_bytes().as_slice()],
        )?;
        // [`Tokens::password_changed`] for every device of the account at once.
        write.run(sql::END_LOGIN_ORIGIN, params![account])?;
        write.forget_expired(tokens.device, now)?;
        write.commit()?;
        Ok(PasswordChange::Stored)
    }

    /// Deletes the expired tokens of every device, a revoked one's too. `vault-auth` calls it once at its start:
    /// it reads every token. An event deletes those of its own device.
    ///
    /// # Errors
    /// [`Error::Time`], or a failure of the database.
    pub fn forget_expired(&mut self, now: u64) -> Result<(), Error> {
        let now = time(now)?;
        let write = self.begin()?;
        write.run(sql::FORGET_ALL_EXPIRED_REFRESH, [now])?;
        write.run(sql::FORGET_ALL_EXPIRED_ACCESS, [now])?;
        write.commit()
    }

    /// SCR-078, R2, after a restore: ends every token, *spent* ones too, and closes every password record.
    /// The rows of `credential` stay, because `recovery_key` hangs on them, and so do the apps' keys. Repeated,
    /// it changes nothing. All is one transaction; then the log is emptied, so that no old record stays in the
    /// database or its log (B5.5).
    /// A password change would reopen a closed record; deleting every token in the same transaction prevents it.
    ///
    /// The tables of SCR-082 are not in this version. **The card that adds `web_session` must extend this:** a
    /// session that forgets loses its rows in `device_key` and `web_session`; a remembered browser loses `part`
    /// and its tokens, and both rows stay.
    ///
    /// # Errors
    /// A failure of the database; [`Error::Busy`] also if another connection goes on reading, and then the
    /// rows are closed already. After any error the mark stays, and the call can be repeated.
    pub fn close_all(&mut self, _: &AuthAfterRestore) -> Result<(), Error> {
        let write = self.begin()?;
        // No end is above this time, so every token counts as expired.
        write.run(sql::FORGET_ALL_EXPIRED_REFRESH, [i64::MAX])?;
        write.run(sql::FORGET_ALL_EXPIRED_ACCESS, [i64::MAX])?;
        write.run(sql::CLOSE_EVERY_RECORD, [])?;
        write.commit()?;
        settle(&self.conn)
    }

    fn with_access(
        &mut self,
        hash: &TokenHash,
        now: u64,
        event: fn(Tokens, &TokenHash, u64) -> Step<Result<(), InvalidToken>>,
    ) -> Result<Result<(), InvalidToken>, Error> {
        let write = self.begin()?;
        let Some(old) = holder(&write.transaction, hash, now)? else {
            return Ok(Err(InvalidToken));
        };
        let step = event(old.clone(), hash, now);
        write.store(&old, now, step)
    }

    /// All reads of one call see one moment.
    fn read(&self) -> Result<Transaction<'_>, Error> {
        Ok(Transaction::new_unchecked(
            &self.conn,
            TransactionBehavior::Deferred,
        )?)
    }

    fn begin(&mut self) -> Result<Write<'_>, Error> {
        let transaction = Transaction::new(&mut self.conn, TransactionBehavior::Immediate)?;
        (self.step)();
        Ok(Write {
            transaction,
            step: self.step,
        })
    }
}

/// The transaction of one event. Dropped without a commit, it changes nothing.
struct Write<'c> {
    transaction: Transaction<'c>,
    step: fn(),
}

impl Write<'_> {
    fn run(&self, sql: &str, params: impl rusqlite::Params) -> Result<usize, Error> {
        let rows = self.transaction.execute(sql, params)?;
        (self.step)();
        Ok(rows)
    }

    fn run_on_one(&self, sql: &str, params: &[&dyn ToSql]) -> Result<(), Error> {
        match self.run(sql, params)? {
            1 => Ok(()),
            _ => Err(Error::Damaged),
        }
    }

    fn commit(self) -> Result<(), Error> {
        self.transaction.commit()?;
        (self.step)();
        Ok(())
    }

    /// Writes what `step` changes in the tokens `old`, commits, and only then gives the answer.
    fn store<T>(self, old: &Tokens, now: u64, step: Step<T>) -> Result<T, Error> {
        step.store(|new, spent| {
            self.forget_expired(new.device, now)?;
            self.write_refresh(old, &new, &spent)?;
            self.write_access(old, &new)?;
            self.commit()
        })
    }

    fn forget_expired(&self, device: DeviceId, now: u64) -> Result<(), Error> {
        let row = params![device.0, time(now)?];
        self.run(sql::FORGET_EXPIRED_REFRESH, row)?;
        self.run(sql::FORGET_EXPIRED_ACCESS, row)?;
        Ok(())
    }

    /// *Replaced* to *spent*, *newest* to *replaced*, then the new row: `refresh_live` refuses another order.
    fn write_refresh(&self, old: &Tokens, new: &Tokens, spent: &SpentChange) -> Result<(), Error> {
        let device = new.device.0;
        match spent {
            SpentChange::Keep => {}
            SpentChange::Add(token) => self.run_on_one(
                sql::SPEND,
                params![device, token.sha256.0, time(token.since)?, time(token.end)?],
            )?,
            SpentChange::ForgetAll => {
                self.run(sql::FORGET_REFRESH, params![device])?;
            }
        }
        let is = |token: &Option<RefreshToken>, other: &RefreshToken| {
            token.is_some_and(|token| same(&token.sha256, &other.sha256))
        };
        for token in old.newest.iter().chain(&old.replaced) {
            if !is(&new.newest, token) && !is(&new.replaced, token) {
                // One that was spent just now stays: the statement ends live ones only.
                self.run(sql::END_REFRESH, params![device, token.sha256.0])?;
            }
        }
        if let Some(token) = new.replaced.filter(|token| is(&old.newest, token)) {
            self.run_on_one(sql::REPLACE, params![device, token.sha256.0])?;
        }
        if let Some(token) = new.newest.filter(|token| !is(&old.newest, token)) {
            self.run(
                sql::ADD_REFRESH,
                params![device, token.sha256.0, time(token.end)?],
            )?;
        }
        Ok(())
    }

    fn write_access(&self, old: &Tokens, new: &Tokens) -> Result<(), Error> {
        let is_in = |tokens: &Tokens, token: &AccessToken| {
            let mut all = tokens.access.iter();
            all.any(|other| same(&other.sha256, &token.sha256))
        };
        for token in old.access.iter().filter(|token| !is_in(new, token)) {
            self.run(sql::END_ACCESS, params![token.sha256.0])?;
        }
        for token in new.access.iter().filter(|token| !is_in(old, token)) {
            let origin = match token.origin {
                Origin::Login => "login",
                Origin::Refresh => "refresh",
            };
            self.run(
                sql::ADD_ACCESS,
                params![
                    token.sha256.0,
                    new.device.0,
                    token.pair.0,
                    token.jkt,
                    origin,
                    time(token.end)?
                ],
            )?;
        }
        Ok(())
    }
}

/// **The only function that stores the tokens of a login.** `login` was confirmed in the transaction `write`, with
/// the record read there. None if the device is gone, or is another account's by now.
fn store_login(
    write: Write<'_>,
    login: &Confirmed,
    now: u64,
    rules: &Rules,
) -> Result<Option<Pair>, Error> {
    let device = login.device();
    let found = state(&write.transaction, device, now)?;
    let Some((key, old)) = found.filter(|(key, _)| key.account == login.account()) else {
        return Ok(None);
    };
    let jkt = thumbprint(&key.pubkey)?;
    let step = old.clone().login(&jkt, now, rules)?;
    write.store(&old, now, step).map(Some)
}

/// Whether a version of `auth.db` is logged in the file. Without this question [`migrate`] would give tables to a
/// file that a crash left without them, or to another database.
fn was_made(conn: &Connection) -> Result<bool, Error> {
    let table: bool = conn.query_row(sql::HAS_LOG, [], |row| row.get(0))?;
    Ok(table && conn.query_row(sql::IS_LOGGED, [DB], |row| row.get(0))?)
}

fn device_key(conn: &Connection, device: DeviceId) -> Result<Option<DeviceKey>, Error> {
    let found = conn.query_row(sql::DEVICE, [device.0], |row| {
        Ok(DeviceKey {
            account: AccountId(row.get(0)?),
            pubkey: row.get(1)?,
        })
    });
    Ok(found.optional()?)
}

/// Moves the log into the database and empties it.
fn settle(conn: &Connection) -> Result<(), Error> {
    let sql = "PRAGMA main.wal_checkpoint(TRUNCATE)";
    // The pragma tells of another connection in its row and not as an error.
    let busy: i64 = conn.query_row(sql, [], |row| row.get(0))?;
    if busy != 0 {
        return Err(Error::Busy);
    }
    Ok(())
}

/// The record of an account that a login may use: none if there is no row, or if the row is closed.
fn record(conn: &Connection, account: AccountId) -> Result<Option<Zeroizing<Vec<u8>>>, Error> {
    let closed = |record: &Zeroizing<Vec<u8>>| bool::from(record.ct_eq(&[0; RECORD_LEN][..]));
    Ok(stored_record(conn, account)?.filter(|record| !closed(record)))
}

/// The record as it is in the row, a closed one too.
fn stored_record(
    conn: &Connection,
    account: AccountId,
) -> Result<Option<Zeroizing<Vec<u8>>>, Error> {
    let found = conn.query_row(sql::RECORD, [account.0], |row| {
        row.get(0).map(Zeroizing::new)
    });
    Ok(found.optional()?)
}

/// The state of the device that has this access token, expired or not.
fn holder(conn: &Connection, hash: &TokenHash, now: u64) -> Result<Option<Tokens>, Error> {
    // Before the search, so that a time that does not fit is an error for an unknown token too.
    time(now)?;
    let device = conn.query_row(sql::HOLDER, [hash.0], |row| row.get(0));
    match device.optional()? {
        Some(device) => Ok(state(conn, DeviceId(device), now)?.map(|(_, tokens)| tokens)),
        None => Ok(None),
    }
}

/// The state of a device without its expired tokens. None if there is no such device.
fn state(
    conn: &Connection,
    device: DeviceId,
    now: u64,
) -> Result<Option<(DeviceKey, Tokens)>, Error> {
    let now = time(now)?;
    let Some(key) = device_key(conn, device)? else {
        return Ok(None);
    };
    let mut tokens = Tokens::new(key.account, device);
    let mut statement = conn.prepare(sql::LIVE_REFRESH)?;
    let mut rows = statement.query(params![device.0, now])?;
    while let Some(row) = rows.next()? {
        let token = RefreshToken {
            sha256: TokenHash(row.get(0)?),
            end: seconds(row, 2)?,
        };
        // `refresh_live` lets a device have one of each.
        if row.get_ref(1)?.as_str() == Ok("newest") {
            tokens.newest = Some(token);
        } else {
            tokens.replaced = Some(token);
        }
    }
    let mut statement = conn.prepare(sql::LIVE_ACCESS)?;
    let mut rows = statement.query(params![device.0, now])?;
    while let Some(row) = rows.next()? {
        let from_login = row.get_ref(3)?.as_str() == Ok("login");
        tokens.access.push(AccessToken {
            sha256: TokenHash(row.get(0)?),
            pair: TokenHash(row.get(1)?),
            jkt: row.get(2)?,
            origin: if from_login {
                Origin::Login
            } else {
                Origin::Refresh
            },
            end: seconds(row, 4)?,
        });
    }
    Ok(Some((key, tokens)))
}

fn spent(
    conn: &Connection,
    device: DeviceId,
    hash: &TokenHash,
) -> Result<Option<SpentToken>, Error> {
    let found = conn.query_row(sql::SPENT, params![device.0, hash.0], |row| {
        Ok(SpentToken {
            sha256: *hash,
            since: seconds(row, 0)?,
            end: seconds(row, 1)?,
        })
    });
    Ok(found.optional()?)
}

/// This module writes no negative time. One put in by damage becomes a time far ahead, and as the time when a
/// token became *spent* that never means *reused*.
fn seconds(row: &rusqlite::Row<'_>, column: usize) -> rusqlite::Result<u64> {
    row.get(column).map(i64::cast_unsigned)
}

fn time(seconds: u64) -> Result<i64, Error> {
    seconds.try_into().map_err(|_| Error::Time)
}

/// The RFC 7638 thumbprint of a device key: the `jkt` of the tokens that are made for it.
fn thumbprint(pubkey: &[u8; 32]) -> Result<String, Error> {
    // In the order that the RFC wants.
    #[derive(Serialize)]
    struct Key {
        crv: &'static str,
        kty: &'static str,
        x: FixedBytes<32>,
    }
    let key = write(&Key {
        crv: "Ed25519",
        kty: "OKP",
        x: FixedBytes(*pubkey),
    });
    let text = key.and_then(|key| write(&FixedBytes(Sha256::digest(key).into())));
    // Neither can fail: there is no map and no writer.
    let text = text.map_err(|_| Error::Damaged)?;
    Ok(text[1..text.len() - 1]
        .iter()
        .copied()
        .map(char::from)
        .collect())
}

fn same(left: &TokenHash, right: &TokenHash) -> bool {
    left.0.ct_eq(&right.0).into()
}
