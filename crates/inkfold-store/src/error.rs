use std::{fmt, io};

use rusqlite::ffi;

/// Why the store refused or failed. It carries no path, no id and no text from the input (INV-7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreError {
    /// The blob is larger than the caller's [`Budget`](crate::Budget).
    OverBudget,
    /// The account may not hold that much.
    OverQuota,
    /// The disk is full, or the disk quota of the process is.
    NoSpace,
    /// The account has no directory, or no database: no file, or one too short to be a database.
    NoSuchAccount,
    NoSuchBlob,
    /// A blob, or a temporary file, of this id is there already. It was not touched.
    BlobExists,
    /// The caller's reader failed, not the disk.
    Reader(io::ErrorKind),
    /// Any other failure of the disk.
    Disk(io::ErrorKind),
    /// The data directory is not an absolute path.
    RelativePath,
    /// This process has a store for the data directory already.
    SecondStore,
    /// The account is not the one of the signed-in user. Said before anything looks whether it exists.
    NotYourAccount,
    NoSuchMessage,
    /// The state of the client is ahead of the account or older than what it keeps.
    CannotCalculateChanges,
    /// The account is not in the state that the caller of a `/set` asked for. Nothing was changed.
    StateMismatch,
    /// The `COMMIT` of a `/set` failed. It is not known whether it took effect: all of the call or none of it.
    CommitFailed,
    /// The call asks for more than one call may: ids, entries, or bytes of the answer. No value was read and nothing
    /// changed.
    TooLarge,
    /// A patch names too many keywords or mailboxes. Nothing was changed. T19b answers it as `invalidArguments`, not as
    /// `requestTooLarge` (SCR-061, 1.2 and 1.7 (3)).
    TooManyKeys,
    /// A keyword is empty or too long.
    KeywordLength,
    /// The name of a mailbox or a device is empty or too long.
    NameLength,
    /// The label of an alias is empty or too long.
    LabelLength,
    /// A `KeyBundle`, a device list or a wrapped `OpenPGP` key is shorter or longer than one can be.
    KeyLength,
    /// The account has no keys yet: its enrolment has not come this far.
    NotEnrolled,
    NoSuchDevice,
    /// The account has a mailbox with this role.
    MailboxExists,
    /// No connection, or no lock on the database, in time.
    Busy,
    /// The source of connections could not open the database.
    NoConnection,
    /// The source gave a connection to another file than the account's.
    WrongDatabase,
    /// This setting of a connection is not as the store needs it: the five of B5.5, the busy timeout,
    /// `ignore_check_constraints`, which must be off, and `read_only`, which a reader must be.
    Setting(&'static str),
    /// A connection holds a temporary table, index, trigger or view.
    TemporaryObjects,
    /// The database has a lower version than this program, 0 included.
    NotMigrated,
    /// The database is newer than this program.
    DatabaseNewer,
    /// The tables were to be made in a database that is not empty.
    DatabaseInUse,
    /// Any other failure of the database, with the extended result code of `SQLite`, or 1 if it has none.
    Database(i32),
}

/// For errors of the disk only: one of the caller's reader is a [`StoreError::Reader`].
impl From<io::Error> for StoreError {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded => Self::NoSpace,
            kind => Self::Disk(kind),
        }
    }
}

/// Keeps the numeric code only: the rest of a `rusqlite` error can hold the path, the SQL or a value.
impl From<rusqlite::Error> for StoreError {
    fn from(error: rusqlite::Error) -> Self {
        let code = match error {
            rusqlite::Error::SqliteFailure(error, _)
            | rusqlite::Error::SqlInputError { error, .. } => error.extended_code.into(),
            _ => ffi::SQLITE_ERROR,
        };
        // The low byte is the primary code: busy has several extended ones.
        match code & 0xff {
            ffi::SQLITE_FULL => Self::NoSpace,
            ffi::SQLITE_BUSY => Self::Busy,
            _ => Self::Database(code),
        }
    }
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OverBudget => f.write_str("blob over the budget"),
            Self::OverQuota => f.write_str("over the quota"),
            Self::NoSpace => f.write_str("no space left"),
            Self::NoSuchAccount => f.write_str("no such account"),
            Self::NoSuchBlob => f.write_str("no such blob"),
            Self::BlobExists => f.write_str("blob exists already"),
            Self::Reader(kind) => write!(f, "reading the input failed: {kind}"),
            Self::Disk(kind) => write!(f, "disk failure: {kind}"),
            Self::RelativePath => f.write_str("the data directory must be an absolute path"),
            Self::SecondStore => f.write_str("the data directory has a store already"),
            Self::NotYourAccount => f.write_str("not the account of this user"),
            Self::NoSuchMessage => f.write_str("no such message"),
            Self::CannotCalculateChanges => f.write_str("cannot calculate the changes"),
            Self::StateMismatch => f.write_str("the account is in another state"),
            Self::CommitFailed => f.write_str("not known whether the changes were stored"),
            Self::TooLarge => f.write_str("too much for one call"),
            Self::TooManyKeys => f.write_str("too many keys in one patch"),
            Self::KeywordLength => f.write_str("a keyword is empty or too long"),
            Self::NameLength => f.write_str("the name is empty or too long"),
            Self::LabelLength => f.write_str("the label is empty or too long"),
            Self::KeyLength => f.write_str("a key or the device list is too short or too long"),
            Self::NotEnrolled => f.write_str("the account is not enrolled"),
            Self::NoSuchDevice => f.write_str("no such device"),
            Self::MailboxExists => f.write_str("there is a mailbox with this role"),
            Self::Busy => f.write_str("the account is busy"),
            Self::NoConnection => f.write_str("the account database could not be opened"),
            Self::WrongDatabase => f.write_str("the connection leads to another database"),
            Self::Setting(name) => write!(f, "setting not in force: {name}"),
            Self::TemporaryObjects => f.write_str("the connection holds temporary objects"),
            Self::NotMigrated => f.write_str("the account database is not migrated"),
            Self::DatabaseNewer => f.write_str("the account database is newer than this program"),
            Self::DatabaseInUse => f.write_str("the database is not empty"),
            Self::Database(code) => write!(f, "database failure with SQLite code {code}"),
        }
    }
}

impl std::error::Error for StoreError {}
