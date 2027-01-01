//! The start of `vault-core`, across all databases: check, copy, migrate (SCR-072, changes 6 and 7; card
//! T32b2). Before it serves anybody, and only there: no call here reads a row of an account.
//!
//! One error names an account by its id, so that a person can find the file (the CTO's reading of question A).
//! Nothing else here gives an id out, and no error holds a path or a login.

use std::collections::BTreeSet;
use std::fmt::{self, Write as _};
use std::fs::{self, DirBuilder, File};
use std::io::{self, ErrorKind};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Component, Path, PathBuf};

use rusqlite::{Connection, OpenFlags, ffi};

use crate::copy::copy_in_steps;
use crate::migrate::migrate_account_in_steps;
use crate::open::{configure, connect_unsettled};
use crate::system::{self, AccountId, SystemError};
use crate::{Error, Migration, account_version};

/// The length of the header that every `SQLite` database starts with.
const HEADER: u64 = 100;
/// A set without an ending is deleted this long after its time (B5.5).
const KEPT: i64 = 35 * 86_400;
const SNAPSHOTS: &str = "snapshots";
const PARTIAL: &str = ".partial";
const OPEN: &str = ".open";
const SYSTEM: &str = "system.db";

/// What a start that goes on did. Numbers only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Upgraded {
    /// The databases that were to be migrated at this start, `system.db` included: after a crash, the rest.
    pub migrated: u32,
    /// The account databases that cannot be read, and the rows of `system.db` whose id names none. With
    /// anything to migrate, a database that cannot be read stops the start; such a row does not.
    pub unreadable: u32,
}

/// Why the start stops. No account is served.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum UpgradeError {
    /// This account's database cannot be read, and something is to be migrated.
    Unreadable(AccountId),
    /// The copy of this account's database, or with `None` of `system.db`, could not be made whole.
    BadCopy(Option<AccountId>),
    /// A set could not be given its new name.
    Rename(ErrorKind),
    /// A newer database, no space, a migration that failed (with its version), or any other failure.
    System(SystemError),
}

impl fmt::Display for UpgradeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable(id) => {
                write!(f, "the database of account {} cannot be read", text(*id))
            }
            Self::BadCopy(Some(id)) => write!(
                f,
                "the copy of the database of account {} failed its check",
                text(*id)
            ),
            Self::BadCopy(None) => f.write_str("the copy of the system database failed its check"),
            Self::Rename(kind) => write!(f, "a set of copies cannot be renamed: {kind}"),
            Self::System(error) => error.fmt(f),
        }
    }
}

/// An [`AccountId`] has no `Debug`, so this says what `Display` says.
impl fmt::Debug for UpgradeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl std::error::Error for UpgradeError {}

impl From<Error> for UpgradeError {
    fn from(error: Error) -> Self {
        Self::System(SystemError::Database(match error {
            // A full disk in the middle of a migration comes as the failure of its file.
            Error::Migration { code, .. } if code & 0xff == ffi::SQLITE_FULL => Error::NoSpace,
            error => error,
        }))
    }
}

impl From<SystemError> for UpgradeError {
    fn from(error: SystemError) -> Self {
        match error {
            SystemError::Database(error) => error.into(),
            error => Self::System(error),
        }
    }
}

impl From<rusqlite::Error> for UpgradeError {
    fn from(error: rusqlite::Error) -> Self {
        Error::from(error).into()
    }
}

impl From<io::Error> for UpgradeError {
    fn from(error: io::Error) -> Self {
        Error::from(error).into()
    }
}

/// The 8-4-4-4-12 form of an id, as it stands in a path.
fn text(AccountId(id): AccountId) -> String {
    let mut text = String::new();
    for (at, byte) in id.iter().enumerate() {
        if matches!(at, 4 | 6 | 8 | 10) {
            text.push('-');
        }
        // Writing to a `String` does not fail.
        write!(text, "{byte:02x}").ok();
    }
    text
}

/// Where the start is, for the tests.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "only the tests look at the folder")
)]
pub(crate) enum Step<'a> {
    /// Unfinished sets are gone.
    Cleared,
    /// The folder of a new set is there.
    Made,
    /// A step inside one copy.
    Copying,
    /// A copy is written and not yet checked, with what the writing answered. A test can change both.
    Copied(&'a Path, &'a mut Result<(), Error>),
    /// This folder is synced.
    Synced(&'a Path),
    /// A set has this name now.
    Named(&'a Path),
    /// A step inside one migration.
    Migrating,
}

type Hook<'a> = dyn FnMut(Step<'_>) + 'a;

/// An account database that has a version.
struct Account {
    id: AccountId,
    /// Below `/data`.
    path: PathBuf,
    version: u32,
}

/// What stands at the path of an account's database.
#[derive(Clone, Copy)]
pub(crate) enum Stands {
    Nothing,
    /// Shorter than the header of a database: *create* did not finish it.
    Short,
    /// Version 0 and no table: the same.
    NotCreated,
    Unreadable,
    Version(u32),
}

/// What that means for an account in this state (SCR-072, change 6, step 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Found {
    LeftOut,
    Unreadable,
    Version(u32),
}

pub(crate) fn classify(state: &str, stands: Stands) -> Found {
    match (state, stands) {
        (_, Stands::Version(version)) => Found::Version(version),
        ("invited", Stands::Nothing | Stands::Short | Stands::NotCreated)
        | ("deleted", Stands::Nothing) => Found::LeftOut,
        _ => Found::Unreadable,
    }
}

/// Opens a file that exists, without following a link at any part of its path.
fn connect(path: &Path, access: OpenFlags) -> Result<Connection, Error> {
    Ok(connect_unsettled(
        path,
        access | OpenFlags::SQLITE_OPEN_NOFOLLOW | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?)
}

/// As [`crate::open_database`], without following a link.
pub(crate) fn writer(path: &Path) -> Result<Connection, Error> {
    match fs::symlink_metadata(path) {
        Ok(file) if file.len() < HEADER => return Err(Error::NoDatabase),
        Err(error) if error.kind() == ErrorKind::NotFound => return Err(Error::NoDatabase),
        other => other?,
    };
    let conn = connect(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    configure(&conn)?;
    Ok(conn)
}

fn stands(path: &Path) -> Stands {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Stands::Nothing,
        Ok(file) if file.is_file() && file.len() < HEADER => return Stands::Short,
        Ok(file) if file.is_file() => {}
        _ => return Stands::Unreadable,
    }
    match writer(path).and_then(|conn| account_version(&conn)) {
        Ok(version) => Stands::Version(version),
        Err(Error::NotCreated) => Stands::NotCreated,
        Err(_) => Stands::Unreadable,
    }
}

/// Before anybody is served: brings `system.db` and every account database to the newest version, after one
/// copy of all of them in `data/snapshots`, or stops.
///
/// `data` is the vault's `/data`. `account_path` gives the path of an account's database below it, and
/// `account_list` their migrations, as [`crate::migrate_account`] takes them. `now` is the time in seconds
/// since 1970. `progress` hears how many of the databases that are to be migrated are done.
///
/// **The caller holds the lock of the vault's directory** (step 7b of card T20d1) from before this call to its end: two
/// processes in here at once would delete each other's sets. Call it before the listeners open, and so never
/// while an enrolment runs. Run again after a crash, it goes on, and it makes no second set while one is not
/// closed.
///
/// # Errors
///
/// [`UpgradeError`]. A call that stops before the first migration has changed no version.
pub fn upgrade_all(
    data: &Path,
    account_path: &dyn Fn(&AccountId) -> PathBuf,
    account_list: &[Migration<'_>],
    now: i64,
    progress: &mut dyn FnMut(u32, u32),
) -> Result<Upgraded, UpgradeError> {
    upgrade_in_steps(data, account_path, account_list, now, progress, &mut |_| {})
}

pub(crate) fn upgrade_in_steps(
    data: &Path,
    account_path: &dyn Fn(&AccountId) -> PathBuf,
    account_list: &[Migration<'_>],
    now: i64,
    progress: &mut dyn FnMut(u32, u32),
    step: &mut Hook<'_>,
) -> Result<Upgraded, UpgradeError> {
    crate::open::absolute(data)?;
    // As the runner refuses it, but before `system.db` or anything else has changed.
    let numbered = (1..).zip(account_list).all(|(n, file)| file.version == n);
    if !numbered || account_list.iter().any(|file| file.sql.contains('\0')) {
        return Err(Error::MigrationList.into());
    }
    let root = data.canonicalize()?;
    let snapshots = root.join(SNAPSHOTS);
    real_folder(&snapshots)?;
    for name in folders(&snapshots, PARTIAL)? {
        fs::remove_dir_all(snapshots.join(name))?;
    }
    step(Step::Cleared);

    // Every version first: what is newer than this program stops the start before anything is done.
    let newest = u32::try_from(account_list.len()).map_err(|_| Error::MigrationList)?;
    let system = writer(&root.join(SYSTEM))?;
    let system_pending = system::version(&system)? < system::NEWEST;
    let mut accounts = Vec::new();
    let mut unreadable = Vec::new();
    let (listed, nameless) = listed(&system)?;
    for (id, state) in listed {
        let path = account_path(&id);
        let path = below(&path, data).or_else(|| below(&path, &root));
        let path = path.ok_or(Error::Path)?;
        match classify(&state, stands(&root.join(&path))) {
            Found::LeftOut => {}
            Found::Unreadable => unreadable.push(id),
            Found::Version(version) if version > newest => return Err(Error::DatabaseNewer.into()),
            Found::Version(version) => accounts.push(Account { id, path, version }),
        }
    }
    let pending = accounts.iter().filter(|account| account.version < newest);
    let all = count(pending.clone().count() + usize::from(system_pending));
    let report = Upgraded {
        migrated: all,
        unreadable: count(unreadable.len() + nameless),
    };
    if all == 0 {
        close(&snapshots, now, step)?;
        return Ok(report);
    }
    if let Some(id) = unreadable.first() {
        return Err(UpgradeError::Unreadable(*id));
    }

    progress(0, all);
    // A set that is not closed is the one of the old versions; a second one would mix them.
    if folders(&snapshots, OPEN)?.is_empty() {
        make_set(&root, &system, &accounts, now, step)?;
    }
    let mut done = 0;
    if system_pending {
        system::migrate_system_in_steps(&system, now, &mut || step(Step::Migrating))?;
        done += 1;
        progress(done, all);
    }
    for account in pending {
        let conn = writer(&root.join(&account.path))?;
        migrate_account_in_steps(&conn, account_list, &mut || step(Step::Migrating))?;
        done += 1;
        progress(done, all);
    }
    close(&snapshots, now, step)?;
    Ok(report)
}

fn count(number: usize) -> u32 {
    u32::try_from(number).unwrap_or(u32::MAX)
}

/// `path` without `data` in front, if it stays below it.
fn below(path: &Path, data: &Path) -> Option<PathBuf> {
    let rest = path.strip_prefix(data).ok()?;
    let plain = rest
        .components()
        .all(|part| matches!(part, Component::Normal(_)));
    plain.then(|| rest.to_owned())
}

/// Every account of `system.db`, of whatever version, with its state, and the number of rows whose id is no
/// BLOB of 16 bytes. Such a row names no file, so nothing of it is migrated or served. These two columns are
/// those of version 1.
fn listed(system: &Connection) -> Result<(Vec<(AccountId, String)>, usize), Error> {
    let mut statement = system.prepare("SELECT uuid, state FROM main.account ORDER BY uuid")?;
    let mut rows = statement.query([])?;
    let (mut accounts, mut nameless) = (Vec::new(), 0);
    while let Some(row) = rows.next()? {
        let Ok(Ok(id)) = row.get_ref(0)?.as_blob().map(<[u8; 16]>::try_from) else {
            nameless += 1;
            continue;
        };
        let state = row.get_ref(1)?.as_str().unwrap_or_default().to_owned();
        accounts.push((AccountId(id), state));
    }
    Ok((accounts, nameless))
}

/// Copies `system.db` and the accounts into one new set, checks each copy, and names it `<time>.open`.
fn make_set(
    root: &Path,
    system: &Connection,
    accounts: &[Account],
    now: i64,
    step: &mut Hook<'_>,
) -> Result<(), UpgradeError> {
    let snapshots = root.join(SNAPSHOTS);
    make_folder(&snapshots)?;
    sync(root, step)?;
    let name = free_name(&snapshots, now)?;
    let partial = snapshots.join(format!("{name}{PARTIAL}"));
    make_folder(&partial)?;
    step(Step::Made);

    let version = system::version(system)?;
    let target = partial.join(SYSTEM);
    copy_one(system, &target, None, step)?;
    let read = |copy: &Connection| match system::version(copy) {
        Ok(version) => Ok(version),
        Err(SystemError::Database(error)) => Err(error),
        Err(_) => Err(Error::MigrationLog),
    };
    verdict(check(&target, read, version), None)?;
    let mut made = BTreeSet::from([partial.clone()]);
    for account in accounts {
        let target = partial.join(&account.path);
        let folder = target.parent().ok_or(Error::Path)?;
        make_folder(folder)?;
        let below_set = folder
            .ancestors()
            .take_while(|folder| folder.starts_with(&partial));
        made.extend(below_set.map(Path::to_owned));
        let conn = writer(&root.join(&account.path))?;
        copy_one(&conn, &target, Some(account.id), step)?;
        let checked = check(&target, account_version, account.version);
        verdict(checked, Some(account.id))?;
    }
    // The deepest first: a folder comes after its parent in the order of a set.
    for folder in made.iter().rev() {
        sync(folder, step)?;
    }
    sync(&snapshots, step)?;
    rename(
        &partial,
        &snapshots.join(format!("{name}{OPEN}")),
        &snapshots,
        step,
    )
}

fn copy_one(
    conn: &Connection,
    target: &Path,
    id: Option<AccountId>,
    step: &mut Hook<'_>,
) -> Result<(), UpgradeError> {
    let mut written = copy_in_steps(conn, target, &mut || step(Step::Copying));
    step(Step::Copied(target, &mut written));
    written.map_err(|error| failed_copy(error, id))
}

/// A database that is damaged makes no whole copy. A full or failing disk stays what it is.
fn failed_copy(error: Error, id: Option<AccountId>) -> UpgradeError {
    match error {
        Error::Sqlite { code }
            if matches!(code & 0xff, ffi::SQLITE_CORRUPT | ffi::SQLITE_NOTADB) =>
        {
            UpgradeError::BadCopy(id)
        }
        error => error.into(),
    }
}

/// Whether the copy is whole in itself and of the version `wanted`. It is opened for reading only, and stays
/// as it was written: not in WAL mode.
pub(crate) fn check(
    copy: &Path,
    version: impl Fn(&Connection) -> Result<u32, Error>,
    wanted: u32,
) -> Result<bool, Error> {
    let conn = connect(copy, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    conn.execute_batch("PRAGMA trusted_schema=OFF")?;
    let answer: String = conn.query_row("PRAGMA quick_check", [], |row| row.get(0))?;
    Ok(answer == "ok" && version(&conn)? == wanted)
}

fn verdict(checked: Result<bool, Error>, id: Option<AccountId>) -> Result<(), UpgradeError> {
    match checked {
        Ok(true) => Ok(()),
        Ok(false)
        | Err(
            Error::NotCreated | Error::AccountVersion | Error::DatabaseNewer | Error::MigrationLog,
        ) => Err(UpgradeError::BadCopy(id)),
        Err(error) => Err(failed_copy(error, id)),
    }
}

/// Renames every set that is still open to the time of its closing, from which its 35 days count. A name that
/// is taken gets a suffix.
fn close(snapshots: &Path, now: i64, step: &mut Hook<'_>) -> Result<(), UpgradeError> {
    for name in folders(snapshots, OPEN)? {
        let closed = snapshots.join(free_name(snapshots, now)?);
        rename(&snapshots.join(name), &closed, snapshots, step)?;
    }
    Ok(())
}

fn rename(
    from: &Path,
    to: &Path,
    snapshots: &Path,
    step: &mut Hook<'_>,
) -> Result<(), UpgradeError> {
    fs::rename(from, to).map_err(|error| UpgradeError::Rename(error.kind()))?;
    step(Step::Named(to));
    sync(snapshots, step)
}

fn sync(folder: &Path, step: &mut Hook<'_>) -> Result<(), UpgradeError> {
    File::open(folder)?.sync_all()?;
    step(Step::Synced(folder));
    Ok(())
}

/// Refuses a `snapshots` that is there and is no folder of its own: through a link, sets would be written and
/// deleted outside `/data`.
fn real_folder(snapshots: &Path) -> Result<(), Error> {
    match fs::symlink_metadata(snapshots) {
        Ok(found) if found.is_dir() => Ok(()),
        Ok(_) => Err(Error::Io(ErrorKind::NotADirectory)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Makes the folder and those above it that are missing, for the owner alone.
fn make_folder(folder: &Path) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(folder)
}

/// The names of the folders below `snapshots` that have this ending. None if there is no `snapshots` yet.
fn folders(snapshots: &Path, ending: &str) -> Result<Vec<String>, Error> {
    let entries = match fs::read_dir(snapshots) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        entries => entries?,
    };
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry?;
        // Not through a link.
        if entry.file_type()?.is_dir()
            && let Ok(name) = entry.file_name().into_string()
            && name.ends_with(ending)
        {
            names.push(name);
        }
    }
    Ok(names)
}

/// The time as the name of a set, or with `-1`, `-2` and so on if that is taken.
pub(crate) fn free_name(snapshots: &Path, now: i64) -> Result<String, Error> {
    let time = set_name(now);
    let mut name = time.clone();
    let mut suffix = 0_u32;
    loop {
        match fs::symlink_metadata(snapshots.join(&name)) {
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(name),
            other => {
                other?;
            }
        }
        // Not reached: it needs 2^32 sets of one second.
        suffix = suffix.checked_add(1).ok_or(Error::TargetExists)?;
        name = format!("{time}-{suffix}");
    }
}

/// Deletes the closed sets that are 35 days old or older, by the time in their names. Returns how many sets
/// have a time after `now`: those are kept. Anything else in the folder is left alone.
///
/// # Errors
///
/// [`Error::Path`], or a failure of the file system.
pub fn remove_old_sets(data: &Path, now: i64) -> Result<u32, Error> {
    crate::open::absolute(data)?;
    let snapshots = data.join(SNAPSHOTS);
    real_folder(&snapshots)?;
    let mut future = 0;
    for name in folders(&snapshots, "")? {
        match set_time(&name) {
            Some(time) if time > now => future += 1,
            Some(time) if now.saturating_sub(time) >= KEPT => {
                fs::remove_dir_all(snapshots.join(name))?;
            }
            _ => {}
        }
    }
    Ok(future)
}

/// `YYYYMMDDTHHMMSSZ` in UTC. The arithmetic of the calendar is Howard Hinnant's `civil_from_days`.
pub(crate) fn set_name(now: i64) -> String {
    let (days, second) = (now.div_euclid(86_400), now.rem_euclid(86_400));
    let days = days + 719_468;
    let (era, of_era) = (days.div_euclid(146_097), days.rem_euclid(146_097));
    let year_of_era = (of_era - of_era / 1460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    // Months counted from March, so that the day that February gains is the last one.
    let from_march = (5 * of_year + 2) / 153;
    let day = of_year - (153 * from_march + 2) / 5 + 1;
    let month = (from_march + 2) % 12 + 1;
    let year = era * 400 + year_of_era + i64::from(month <= 2);
    let (hour, minute, second) = (second / 3600, second / 60 % 60, second % 60);
    format!("{year:04}{month:02}{day:02}T{hour:02}{minute:02}{second:02}Z")
}

/// The time of a closed set, if this is the name of one.
pub(crate) fn set_time(name: &str) -> Option<i64> {
    let (time, suffix) = match name.split_once('-') {
        Some((time, suffix)) => (time, Some(suffix)),
        None => (name, None),
    };
    if let Some(suffix) = suffix {
        let number: u32 = suffix.parse().ok()?;
        if number == 0 || number.to_string() != suffix {
            return None;
        }
    }
    let part = |from: usize, to: usize| time.get(from..to)?.parse::<i64>().ok();
    let (year, month, day) = (part(0, 4)?, part(4, 6)?, part(6, 8)?);
    let (hour, minute, second) = (part(9, 11)?, part(11, 13)?, part(13, 15)?);
    let year = year - i64::from(month <= 2);
    let (era, year_of_era) = (year.div_euclid(400), year.rem_euclid(400));
    let of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let of_era = 365 * year_of_era + year_of_era / 4 - year_of_era / 100 + of_year;
    let days = era * 146_097 + of_era - 719_468;
    let seconds = days * 86_400 + hour * 3600 + minute * 60 + second;
    // A day or an hour that does not exist, and every other form, gives another name back.
    (set_name(seconds) == time).then_some(seconds)
}
