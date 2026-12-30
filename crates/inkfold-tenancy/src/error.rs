//! The refusals. None carries a path, a key, SQL, a stored value or text from `SQLite` (INV-7).

use std::fmt;
use std::io;

use rusqlite::ffi;

/// Why a call failed. Where a variant holds a `code`, it is the extended result code of `SQLite`, or 1
/// (`SQLITE_ERROR`) if the failure has none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The process may open fewer files than the pool needs.
    FileLimit,
    /// The path is not absolute, or `SQLite` cannot take it.
    Path,
    /// There is no such database: no file, or one too short to be a database.
    NoDatabase,
    /// [`crate::create_database`] found a file at the path.
    DatabaseExists,
    /// The database does not accept this setting, or a migration changed it.
    Setting(Setting),
    /// The pool had nothing free within the time the caller gave.
    Busy,
    /// The list of migrations does not run from 1 without a gap or a repeat, or its SQL holds a NUL.
    MigrationList,
    /// The numbers logged in the database do not run from 1 without a hole.
    MigrationLog,
    /// The database is newer than the list of migrations.
    DatabaseNewer,
    /// The account database has version 0 and no table: *create* of the store did not finish it.
    NotCreated,
    /// The account database has tables and version 0, a version and no table, or a negative version.
    AccountVersion,
    /// This migration failed and was rolled back. The ones before it stay applied.
    Migration { version: u32, code: i32 },
    /// The SQL of this migration ended its transaction. What it did up to there may be in the database.
    MigrationEndedTransaction { version: u32 },
    /// The SQL of this migration changed `user_version`, which only the runner sets. It was rolled back.
    MigrationSetVersion { version: u32 },
    /// The target of a copy exists. It was not touched.
    TargetExists,
    /// The disk or the database is full.
    NoSpace,
    /// Any other failure of `SQLite`.
    Sqlite { code: i32 },
    /// Any other failure of the file system.
    Io(io::ErrorKind),
}

/// One of the five settings that every connection has (B5.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Setting {
    Wal,
    Synchronous,
    ForeignKeys,
    SecureDelete,
    TrustedSchema,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::FileLimit => "the process may open too few files",
            Self::Path => "the path of a database must be absolute",
            Self::NoDatabase => "no such database",
            Self::DatabaseExists => "the database exists already",
            Self::Setting(setting) => return write!(f, "setting not in force: {setting:?}"),
            Self::Busy => "no connection became free in time",
            Self::MigrationList => "the list of migrations is faulty",
            Self::MigrationLog => "the log of migrations has a hole",
            Self::DatabaseNewer => "the database is newer than this program",
            Self::NotCreated => "the account database was not finished",
            Self::AccountVersion => "the account database has no valid version",
            Self::Migration { version, code } => {
                return write!(f, "migration {version} failed with SQLite code {code}");
            }
            Self::MigrationEndedTransaction { version } => {
                return write!(f, "migration {version} ended its transaction");
            }
            Self::MigrationSetVersion { version } => {
                return write!(f, "migration {version} set the version itself");
            }
            Self::TargetExists => "the target of the copy exists already",
            Self::NoSpace => "no space left",
            Self::Sqlite { code } => return write!(f, "SQLite failed with code {code}"),
            Self::Io(kind) => return write!(f, "the file system failed: {kind}"),
        })
    }
}

impl std::error::Error for Error {}

/// The numeric code only: the rest of a `rusqlite` error can hold the path, the SQL or a value.
pub(crate) fn code(error: &rusqlite::Error) -> i32 {
    match error {
        rusqlite::Error::SqliteFailure(error, _) | rusqlite::Error::SqlInputError { error, .. } => {
            error.extended_code.into()
        }
        _ => ffi::SQLITE_ERROR,
    }
}

impl From<rusqlite::Error> for Error {
    fn from(error: rusqlite::Error) -> Self {
        match code(&error) {
            ffi::SQLITE_FULL => Self::NoSpace,
            code => Self::Sqlite { code },
        }
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded => Self::NoSpace,
            kind => Self::Io(kind),
        }
    }
}
