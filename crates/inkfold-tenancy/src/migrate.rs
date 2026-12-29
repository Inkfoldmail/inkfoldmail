//! Running numbered, forward-only migrations on one database.

use rusqlite::fallible_iterator::FallibleIterator;
use rusqlite::{Connection, Transaction, TransactionBehavior, params};

use crate::Error;
use crate::error::code;
use crate::open::{configure, in_force};

/// One migration file: `system/NNN.sql` or `account/NNN.sql`.
#[derive(Clone, Copy)]
pub struct Migration<'a> {
    pub version: u32,
    pub sql: &'a str,
}

/// Brings a database that holds its own `migration` table up to the last migration of the list.
///
/// `db` and `applied` go into the columns of those names. Each migration runs in a transaction of its own
/// together with its row in the log, so a crash leaves the database at one numbered version. The first
/// migration must create the table. Run again, the call goes on where it stopped.
///
/// # Errors
///
/// [`Error::MigrationList`], [`Error::MigrationLog`] and [`Error::DatabaseNewer`] before anything is
/// changed; [`Error::Migration`] or [`Error::MigrationEndedTransaction`] for the file that failed; or
/// another failure of `SQLite`.
///
/// [`Error::Setting`] if one of the five settings is not in force at the end, because a migration changed
/// it. The migrations may have been applied, or one may have failed; the next run on a new connection tells.
/// Only [`Error::MigrationEndedTransaction`] goes before it, since no later run would tell that.
///
/// Before it returns either of these two, the call sets the five settings again. If that fails, it returns
/// that failure in place of [`Error::Setting`], but drops it and still returns
/// [`Error::MigrationEndedTransaction`]. The caller should still close the connection: the migration did something it must not
/// do, and only the five settings are put back, not what else it may have changed on the connection.
pub fn migrate(
    conn: &Connection,
    db: &str,
    applied: i64,
    list: &[Migration<'_>],
) -> Result<(), Error> {
    migrate_in_steps(conn, db, applied, list, &mut || {})
}

/// `step` is called between the steps, for the crash test.
pub(crate) fn migrate_in_steps(
    conn: &Connection,
    db: &str,
    applied: i64,
    list: &[Migration<'_>],
    step: &mut dyn FnMut(),
) -> Result<(), Error> {
    run_and_check(conn, &Kept::InLog { db, applied }, list, step)
}

/// Brings the database of one account up to the last migration of the list.
///
/// Its version is `user_version` (SCR-038, decision 1). Each migration runs in one transaction with the
/// change of that number, so a crash leaves the database at one version. Entry 1 of the list is never run:
/// *create* of the store makes version 1. Run again, the call goes on where it stopped.
///
/// # Errors
///
/// [`Error::MigrationList`], [`Error::NotCreated`], [`Error::AccountVersion`] and [`Error::DatabaseNewer`]
/// before anything is changed; [`Error::MigrationSetVersion`] for a file that changed `user_version`, which
/// is rolled back; and as [`migrate`] does, [`Error::Migration`], [`Error::MigrationEndedTransaction`],
/// [`Error::Setting`] or another failure of `SQLite`. What [`migrate`] says of the settings holds here too.
pub fn migrate_account(conn: &Connection, list: &[Migration<'_>]) -> Result<(), Error> {
    migrate_account_in_steps(conn, list, &mut || {})
}

/// `step` is called between the steps, for the crash test.
pub(crate) fn migrate_account_in_steps(
    conn: &Connection,
    list: &[Migration<'_>],
    step: &mut dyn FnMut(),
) -> Result<(), Error> {
    run_and_check(conn, &Kept::InFile, list, step)
}

/// The version of the database of one account, 1 or more. It only reads.
///
/// # Errors
///
/// [`Error::NotCreated`], [`Error::AccountVersion`], or a failure of `SQLite`.
pub fn account_version(conn: &Connection) -> Result<u32, Error> {
    // One statement: between two, a *create* could commit, and the number would not fit the tables.
    let (version, table): (i64, bool) = conn.query_row(
        "SELECT user_version, EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='table')
         FROM pragma_user_version",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    match u32::try_from(version) {
        Ok(0) if !table => Err(Error::NotCreated),
        Ok(version) if version > 0 && table => Ok(version),
        _ => Err(Error::AccountVersion),
    }
}

/// Where a database keeps its version.
enum Kept<'a> {
    /// In the rows of its table `migration`.
    InLog { db: &'a str, applied: i64 },
    /// In `user_version`: the database of an account.
    InFile,
}

impl Kept<'_> {
    /// The number of migrations that the database has, of the `known` ones.
    fn read(&self, conn: &Connection, known: usize) -> Result<usize, Error> {
        let done = match self {
            Self::InLog { db, .. } => logged(conn, db)?,
            Self::InFile => {
                usize::try_from(account_version(conn)?).map_err(|_| Error::DatabaseNewer)?
            }
        };
        if done > known {
            return Err(Error::DatabaseNewer);
        }
        Ok(done)
    }

    /// Writes the version of `file`, whose SQL has run in this transaction.
    fn write(&self, transaction: &Transaction<'_>, file: &Migration<'_>) -> Result<(), Error> {
        let failed = |error| failure(file, &error);
        let version = file.version;
        match self {
            Self::InLog { db, applied } => {
                transaction
                    .execute(
                        "INSERT INTO main.migration(db, version, applied) VALUES(?1, ?2, ?3)",
                        params![db, version, applied],
                    )
                    .map_err(failed)?;
            }
            Self::InFile => {
                if user_version(transaction).map_err(failed)? + 1 != i64::from(version) {
                    return Err(Error::MigrationSetVersion { version });
                }
            }
        }
        Ok(())
    }
}

fn run_and_check(
    conn: &Connection,
    kept: &Kept<'_>,
    list: &[Migration<'_>],
    step: &mut dyn FnMut(),
) -> Result<(), Error> {
    let ran = run_list(conn, kept, list, step);
    // The settings are put back for a caller that goes on with the connection all the same.
    match (ran, in_force(conn)) {
        (Err(ended @ Error::MigrationEndedTransaction { .. }), _) => {
            // Its failure is dropped: it matters less than a database between two versions.
            configure(conn).ok();
            Err(ended)
        }
        (_, Err(setting @ Error::Setting(_))) => configure(conn).and(Err(setting)),
        (ran, checked) => ran.and(checked),
    }
}

fn run_list(
    conn: &Connection,
    kept: &Kept<'_>,
    list: &[Migration<'_>],
    step: &mut dyn FnMut(),
) -> Result<(), Error> {
    let numbered = (1..).zip(list).all(|(n, file)| file.version == n);
    // SQLite stops reading at a NUL and would leave out the rest without an error.
    if !numbered || list.iter().any(|file| file.sql.contains('\0')) {
        return Err(Error::MigrationList);
    }
    while kept.read(conn, list.len())? < list.len() {
        step();
        let transaction = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
        // Again under the write lock: another connection may have been faster.
        let done = kept.read(conn, list.len())?;
        if let Some(file) = list.get(done) {
            run(&transaction, file)?;
            step();
            kept.write(&transaction, file)?;
            if matches!(kept, Kept::InLog { .. }) {
                step();
            }
            transaction
                .commit()
                .map_err(|error| failure(file, &error))?;
            if matches!(kept, Kept::InFile) {
                let second = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
                step();
                second.pragma_update(None, "user_version", file.version)?;
                second.commit()?;
            }
            step();
        }
    }
    Ok(())
}

/// Runs the SQL of one file, and stops at the statement that ends the transaction. Looking only at the end
/// would miss a `COMMIT` with a `BEGIN` after it.
fn run(transaction: &Transaction<'_>, file: &Migration<'_>) -> Result<(), Error> {
    let failed = |error| failure(file, &error);
    let mut batch = rusqlite::Batch::new(transaction, file.sql);
    while let Some(mut statement) = batch.next().map_err(failed)? {
        let mut rows = statement.raw_query();
        while rows.next().map_err(failed)?.is_some() {}
        if transaction.is_autocommit() {
            return Err(Error::MigrationEndedTransaction {
                version: file.version,
            });
        }
    }
    Ok(())
}

fn failure(file: &Migration<'_>, error: &rusqlite::Error) -> Error {
    Error::Migration {
        version: file.version,
        code: code(error),
    }
}

fn user_version(conn: &Connection) -> rusqlite::Result<i64> {
    conn.pragma_query_value(None, "user_version", |row| row.get(0))
}

/// The number of migrations in the log of the database.
fn logged(conn: &Connection, db: &str) -> Result<usize, Error> {
    let table: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='table' AND name='migration')",
        [],
        |row| row.get(0),
    )?;
    if !table {
        return Ok(0);
    }
    let mut statement =
        conn.prepare("SELECT version FROM main.migration WHERE db=?1 ORDER BY version")?;
    let mut rows = statement.query([db])?;
    let mut done = 0_usize;
    for expected in 1_i64.. {
        let Some(row) = rows.next()? else { break };
        if row.get_ref(0)?.as_i64() != Ok(expected) {
            return Err(Error::MigrationLog);
        }
        done += 1;
    }
    Ok(done)
}
