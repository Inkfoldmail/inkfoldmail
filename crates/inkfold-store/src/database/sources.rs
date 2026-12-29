//! Two sources of connections for the store's own tests. The product's source is the pool.

use std::collections::HashMap;
use std::fs;
use std::io::ErrorKind;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use rusqlite::{Connection, OpenFlags};

use super::{Databases, Lease, LeaseError};
use crate::AccountUuid;
use crate::names::database_path;

/// The length of the header that every `SQLite` database starts with.
const HEADER: u64 = 100;

/// Opens the file for one lease and closes it at the end.
pub(super) struct OneAtATime {
    pub data: PathBuf,
}

impl Databases for OneAtATime {
    fn writer(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        open(&self.data, a, Access::Writer).map(|conn| Lease::new(Box::new(conn)))
    }

    fn reader(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        open(&self.data, a, Access::Reader).map(|conn| Lease::new(Box::new(conn)))
    }
}

/// Keeps one writer and one reader open for each account between leases, as the pool does. One that is out
/// is [`LeaseError::Busy`] at once.
pub(super) struct KeepsOpen {
    data: PathBuf,
    /// `None` while the connection is out.
    idle: Mutex<HashMap<(AccountUuid, Access), Option<Connection>>>,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Access {
    Writer,
    Reader,
}

impl KeepsOpen {
    pub fn new(data: PathBuf) -> Self {
        Self {
            data,
            idle: Mutex::default(),
        }
    }

    fn lease(&self, a: AccountUuid, access: Access) -> Result<Lease<'_>, LeaseError> {
        let key = (a, access);
        let mut idle = self.idle.lock().unwrap();
        let conn = match idle.get_mut(&key) {
            Some(place) => place.take().ok_or(LeaseError::Busy)?,
            None => open(&self.data, a, access)?,
        };
        idle.insert(key, None);
        Ok(Lease::new(Kept {
            source: self,
            key,
            conn: Some(conn),
        }))
    }
}

impl Databases for KeepsOpen {
    fn writer(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        self.lease(a, Access::Writer)
    }

    fn reader(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        self.lease(a, Access::Reader)
    }
}

struct Kept<'a> {
    source: &'a KeepsOpen,
    key: (AccountUuid, Access),
    conn: Option<Connection>,
}

impl Deref for Kept<'_> {
    type Target = Connection;

    fn deref(&self) -> &Connection {
        self.conn.as_ref().unwrap()
    }
}

impl Drop for Kept<'_> {
    fn drop(&mut self) {
        let conn = self.conn.take();
        self.source.idle.lock().unwrap().insert(self.key, conn);
    }
}

/// Opens a file that must be there, with the five settings of B5.5 and the timeout.
pub(super) fn open(data: &Path, a: AccountUuid, access: Access) -> Result<Connection, LeaseError> {
    let path = database_path(data, a);
    // Looks at the length only: opening the file here and closing it would drop SQLite's locks.
    match fs::metadata(&path) {
        Ok(file) if file.len() >= HEADER => {}
        Ok(_) => return Err(LeaseError::NoDatabase),
        Err(error) if error.kind() == ErrorKind::NotFound => return Err(LeaseError::NoDatabase),
        Err(_) => return Err(LeaseError::Failed),
    }
    let flags = match access {
        Access::Writer => OpenFlags::SQLITE_OPEN_READ_WRITE,
        Access::Reader => OpenFlags::SQLITE_OPEN_READ_ONLY,
    };
    Connection::open_with_flags(path, flags | OpenFlags::SQLITE_OPEN_NO_MUTEX)
        .and_then(|conn| configure(&conn).map(|()| conn))
        .map_err(|_| LeaseError::Failed)
}

pub(super) fn configure(conn: &Connection) -> rusqlite::Result<()> {
    conn.busy_timeout(Duration::from_secs(5))?;
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA synchronous=FULL;
         PRAGMA foreign_keys=ON;
         PRAGMA secure_delete=ON;
         PRAGMA trusted_schema=OFF;",
    )
}
