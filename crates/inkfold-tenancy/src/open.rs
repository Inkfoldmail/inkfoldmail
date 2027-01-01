//! Opening one database with the five settings of B5.5.

use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use rusqlite::{Connection, OpenFlags};

use crate::{Error, Setting};

/// The length of the header that every `SQLite` database starts with.
const HEADER: u64 = 100;

/// Opens a database that must exist, for reading and writing. A missing file is an error and stays
/// missing. A file shorter than the header of a database counts as missing and is not changed: `SQLite`
/// would take one of 0 or 1 bytes for a new database, and a lost one would come back empty.
///
/// # Errors
///
/// [`Error::Path`], [`Error::NoDatabase`], [`Error::Setting`], or a failure of `SQLite` or the file system.
pub fn open_database(path: &Path) -> Result<Connection, Error> {
    connect(path, OpenFlags::SQLITE_OPEN_READ_WRITE)
}

/// Opens a connection that cannot write. The database must be in WAL mode already.
pub(crate) fn open_reader(path: &Path) -> Result<Connection, Error> {
    connect(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
}

/// Creates a database that must not exist, and opens it for reading and writing. If that fails, the file
/// is removed again. A crash in this call can leave an empty file, which [`open_database`] refuses as missing.
///
/// # Errors
///
/// [`Error::Path`], [`Error::DatabaseExists`], [`Error::Setting`], or a failure of `SQLite` or the file
/// system.
pub fn create_database(path: &Path) -> Result<Connection, Error> {
    absolute(path)?;
    // Not SQLite's own flag to create: that one opens a file that exists.
    let file = create_new(path, Error::DatabaseExists)?;
    // Closed before SQLite opens it: closing a second descriptor later would drop SQLite's file locks.
    drop(file);
    let created = connect_file(path, OpenFlags::SQLITE_OPEN_READ_WRITE)
        .and_then(|conn| sync_directory(path).map(|()| conn));
    if created.is_err() {
        remove(path);
    }
    created
}

fn connect(path: &Path, access: OpenFlags) -> Result<Connection, Error> {
    absolute(path)?;
    match fs::metadata(path) {
        Ok(file) if file.len() < HEADER => return Err(Error::NoDatabase),
        Err(error) if error.kind() == ErrorKind::NotFound => return Err(Error::NoDatabase),
        other => other?,
    };
    connect_file(path, access)
}

/// Every connection of this crate to a file comes from here, before its other settings. Temporary tables and sorts
/// stay in memory: the sandbox of `vault-core` has no folder for their files (D-1, card T28e1).
pub(crate) fn connect_unsettled(
    path: impl AsRef<Path>,
    flags: OpenFlags,
) -> rusqlite::Result<Connection> {
    let conn = Connection::open_with_flags(path, flags)?;
    conn.execute_batch("PRAGMA temp_store=MEMORY")?;
    Ok(conn)
}

fn connect_file(path: &Path, access: OpenFlags) -> Result<Connection, Error> {
    let conn = connect_unsettled(path, access | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
    configure(&conn)?;
    Ok(conn)
}

/// The bundled `SQLite` reads a name that starts with `file:` as a URI, whatever the flags say, and gives
/// an empty name and `:memory:` a meaning of their own. An absolute path is none of these.
pub(crate) fn absolute(path: &Path) -> Result<(), Error> {
    if path.is_absolute() {
        Ok(())
    } else {
        Err(Error::Path)
    }
}

/// Creates the file, or fails with `exists` if there is anything at the path, a dangling link included.
/// Only its owner may read or write it. `SQLite` gives `-wal` and `-shm` the mode of the database.
pub(crate) fn create_new(path: &Path, exists: Error) -> Result<File, Error> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
    options.open(path).map_err(|error| match error.kind() {
        ErrorKind::AlreadyExists => exists,
        _ => error.into(),
    })
}

/// Makes the entry of a new file in its directory durable.
pub(crate) fn sync_directory(path: &Path) -> Result<(), Error> {
    let directory = path.parent().ok_or(Error::Path)?;
    File::open(directory)?.sync_all()?;
    Ok(())
}

/// Removes a file that a failed call made. If that fails too, the file stays, and the caller learns of the
/// first failure; the next call refuses the file by name.
pub(crate) fn remove(path: &Path) {
    fs::remove_file(path).ok();
}

/// Sets the five settings. Only WAL is a property of the file; the others hold for one connection.
pub(crate) fn configure(conn: &Connection) -> Result<(), Error> {
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA synchronous=FULL;
         PRAGMA foreign_keys=ON;
         PRAGMA secure_delete=ON;
         PRAGMA trusted_schema=OFF;",
    )?;
    in_force(conn)
}

/// Reads the five settings back. `SQLite` does not report a setting that it did not take.
pub(crate) fn in_force(conn: &Connection) -> Result<(), Error> {
    let mode: String = conn.pragma_query_value(None, "journal_mode", |row| row.get(0))?;
    if mode != "wal" {
        return Err(Error::Setting(Setting::Wal));
    }
    for (setting, name, wanted) in [
        (Setting::Synchronous, "synchronous", 2),
        (Setting::ForeignKeys, "foreign_keys", 1),
        (Setting::SecureDelete, "secure_delete", 1),
        (Setting::TrustedSchema, "trusted_schema", 0),
    ] {
        let value: i64 = conn.pragma_query_value(None, name, |row| row.get(0))?;
        if value != wanted {
            return Err(Error::Setting(setting));
        }
    }
    Ok(())
}
