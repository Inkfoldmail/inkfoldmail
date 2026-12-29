//! The file `account.db`: where its connections come from, the check of each one, its tables and its version
//! (SCR-038, decision 1).

use std::ops::Deref;
use std::path::Path;

use rusqlite::{Connection, Transaction, TransactionBehavior};

use crate::{AccountUuid, StoreError};

#[cfg(test)]
mod sources;
#[cfg(test)]
mod tests;

/// The one copy of the contract. It makes the tables and the first rows of `state`.
const TABLES: &str = include_str!("../../../spec/account.sql");
/// `PRAGMA user_version` of a file with [`TABLES`].
const VERSION: i64 = 1;

/// Where the connections to the account databases come from. `vault-core` joins the pool to the store
/// with it.
///
/// A source opens only a file that is there, at [`database_path`](crate::names::database_path), with the five
/// settings of B5.5 and a busy timeout. It does not ask who wants the connection: the caller has checked that.
pub(crate) trait Databases: Send + Sync {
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
pub(crate) struct Lease<'a>(Box<dyn Deref<Target = Connection> + 'a>);

impl<'a> Lease<'a> {
    pub(crate) fn new(connection: impl Deref<Target = Connection> + 'a) -> Self {
        Self(Box::new(connection))
    }
}

/// Why there is no connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LeaseError {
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

/// The account databases. Every connection that the store uses comes out of here, checked.
pub(crate) struct AccountStore {
    databases: Box<dyn Databases>,
}

impl AccountStore {
    /// `data` is the vault's `/data`.
    ///
    /// # Errors
    /// [`StoreError::RelativePath`]: the bundled `SQLite` reads a name that starts with `file:` as a URI.
    pub(crate) fn new(
        data: &Path,
        databases: impl Databases + 'static,
    ) -> Result<Self, StoreError> {
        if !data.is_absolute() {
            return Err(StoreError::RelativePath);
        }
        Ok(Self {
            databases: Box::new(databases),
        })
    }

    /// A connection for writing to a database of this version.
    fn writer(&self, a: AccountUuid) -> Result<Lease<'_>, StoreError> {
        let lease = self.databases.writer(a)?;
        check_connection(&lease.0)?;
        check_version(&lease.0)?;
        Ok(lease)
    }

    /// A connection for reading from a database of this version.
    fn reader(&self, a: AccountUuid) -> Result<Lease<'_>, StoreError> {
        let lease = self.databases.reader(a)?;
        check_connection(&lease.0)?;
        check_version(&lease.0)?;
        Ok(lease)
    }

    /// Makes the tables in the empty database of an account, in one transaction. `limit` is its quota in bytes.
    ///
    /// # Errors
    /// [`StoreError::DatabaseInUse`] if the database has a version or holds anything; it is not changed. After
    /// any other error the tables may be there: a `COMMIT` that failed can still have taken effect.
    fn make_tables(&self, a: AccountUuid, limit: i64) -> Result<(), StoreError> {
        self.make_tables_in_steps(a, limit, &mut |_| ())
    }

    /// `step` gets the connection before the transaction, after each part of it and after the commit.
    fn make_tables_in_steps(
        &self,
        a: AccountUuid,
        limit: i64,
        step: &mut dyn FnMut(&Connection),
    ) -> Result<(), StoreError> {
        let lease = self.databases.writer(a)?;
        check_connection(&lease.0)?;
        step(&lease.0);
        // Dropped without a commit, it rolls back.
        let transaction = Transaction::new_unchecked(&lease.0, TransactionBehavior::Immediate)?;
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
        step(&lease.0);
        Ok(())
    }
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

/// Whether the schema `main` or `temp` has a table, an index, a trigger or a view.
fn holds_anything(conn: &Connection, schema: &str) -> Result<bool, StoreError> {
    let sql = format!("SELECT EXISTS(SELECT 1 FROM {schema}.sqlite_schema)");
    Ok(conn.query_row(&sql, [], |row| row.get(0))?)
}
