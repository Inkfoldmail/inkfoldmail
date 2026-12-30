//! Copying one database.

use std::path::Path;

use rusqlite::Connection;

use crate::Error;
use crate::open::{absolute, create_new, remove, sync_directory};

/// Writes a complete copy of the database behind `conn` to `target`, an absolute path in UTF-8 where nothing
/// exists yet. Success means that the copy is whole and on the disk. On an error the call removes the file it
/// made; after a crash an incomplete one may be left.
///
/// The copy is not in WAL mode. [`crate::open_database`] sets that again.
///
/// # Errors
///
/// [`Error::Path`], [`Error::TargetExists`], [`Error::NoSpace`], or another failure of `SQLite` or the file
/// system.
pub fn copy(conn: &Connection, target: &Path) -> Result<(), Error> {
    copy_in_steps(conn, target, &mut || {})
}

/// `step` is called between the steps, for the crash test.
pub(crate) fn copy_in_steps(
    conn: &Connection,
    target: &Path,
    step: &mut dyn FnMut(),
) -> Result<(), Error> {
    absolute(target)?;
    let name = target.to_str().ok_or(Error::Path)?;
    step();
    // SQLite takes a target that is an empty file. Making it here leaves no gap between the check that
    // nothing exists and the copy, and the file is ours to remove.
    let file = create_new(target, Error::TargetExists)?;
    step();
    let mut write = || {
        conn.execute("VACUUM INTO ?1", [name])?;
        step();
        file.sync_all()?;
        step();
        sync_directory(target)?;
        step();
        Ok(())
    };
    let written = write();
    if written.is_err() {
        remove(target);
    }
    written
}
