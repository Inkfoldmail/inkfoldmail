//! `inkfoldmail doctor --vault <dir>`: what would stop the vault, or what it could only log (card T44d1).
//! The two lines on the web name come from [`crate::web`] (card T44c1).
//!
//! It changes no file. Of the databases it opens `system.db` alone, through [`look`]: `auth.db` belongs to
//! `vault-auth` (SCR-062) and an account's to its account (INV-11), so it asks for their length only. No line
//! holds a path below `accounts` or an id.

use crate::ids::{VAULT_AUTH, VAULT_CORE};
use crate::report::Outcome;
use inkfold_tenancy::Error;
use inkfold_tenancy::system::{Look, SystemError, look};
use std::fs::{self, DirEntry, Metadata};
use std::io::{self, ErrorKind, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// A set as old as this is not young (card T44d1).
const YOUNG_SECONDS: u64 = 48 * 60 * 60;

/// What the walk below the `replaced-*` folders may look at, and how deep.
const ASIDE_ENTRIES: usize = 10_000;
const ASIDE_DEPTH: u8 = 8;

/// The length of the header that every `SQLite` database starts with.
const HEADER: u64 = 100;

/// One line of the report.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Line {
    pub(crate) name: &'static str,
    pub(crate) outcome: Outcome,
    pub(crate) text: String,
}

/// What stands where a database should be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Database {
    Missing,
    /// It holds nothing: too short to be a database, and no log beside it.
    HalfMade,
    /// Too short to be a database, and a log with something in it beside it.
    CutOff,
    /// It cannot be looked up, or is no file.
    Unreadable,
    /// Long enough. Nothing else is known.
    Present,
}

/// The accounts, as numbers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Accounts {
    all: usize,
    without_database: usize,
    closed_directories: usize,
}

/// Whose the folders must be. A value, so that tests run without root. `auth_owner` and `logins_of` are both
/// `vault-auth` in the product; a test needs them to differ.
pub(crate) struct Ids {
    pub(crate) root: u32,
    pub(crate) core: u32,
    pub(crate) auth_owner: u32,
    pub(crate) logins_of: u32,
}

pub(crate) const IDS: Ids = Ids {
    root: 0,
    core: VAULT_CORE,
    auth_owner: VAULT_AUTH,
    logins_of: VAULT_AUTH,
};

/// Writes the report of the vault's folder and gives the exit code.
///
/// # Errors
///
/// When the writer fails.
pub(crate) fn doctor(vault: &Path, web: [Line; 2], out: &mut impl Write) -> io::Result<u8> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok();
    let now = now.map(|since| since.as_secs());
    report(
        inspect(vault, Path::new("/"), &IDS, now, free(vault)),
        web,
        out,
    )
}

/// Writes the lines, then the two web lines.
///
/// # Errors
///
/// When the writer fails.
pub(crate) fn report(lines: Vec<Line>, web: [Line; 2], out: &mut impl Write) -> io::Result<u8> {
    for line in lines.into_iter().chain(web) {
        writeln!(out, "{}  {}: {}", line.outcome.word(), line.name, line.text)?;
    }
    out.flush()?;
    // SCR-040: 0 needs a line for every check, and this report has none for those of DNS and of the hosts.
    Ok(1)
}

/// One line for each check. `now` is in seconds since 1970 UTC, `None` if the clock is before 1970; `space` is
/// what [`free`] gave. `top` is the highest ancestor checked, normally `/`.
pub(crate) fn inspect(
    vault: &Path,
    top: &Path,
    ids: &Ids,
    now: Option<u64>,
    space: Option<(u64, u64)>,
) -> Vec<Line> {
    let (data, auth) = (vault.join("data"), vault.join("auth"));
    // A link in the place of a folder is not the folder.
    let data_is_dir = fs::symlink_metadata(&data).is_ok_and(|found| found.is_dir());
    let accounts = accounts(&data.join("accounts"));
    [
        ("system database", system(&data.join("system.db"))),
        ("login database", login(database(&auth.join("auth.db")))),
        ("account databases", account_databases(accounts)),
        ("blob directories", blob_directories(accounts)),
        ("rights of auth", auth_rights(&auth, ids.auth_owner)),
        (
            "owners",
            owners(data_is_dir.then(|| strangers(&data, ids.core)).flatten()),
        ),
        ("backup", backup(vault, now)),
        ("space", room(space)),
        ("vault's folder", vault_folder(vault, ids.root)),
        (
            "rights of backup",
            backup_rights(&vault.join("backup"), ids.root),
        ),
        ("old login folder", old_login_folder(&data, data_is_dir)),
        ("copies below data", copies(&data)),
        ("logins in data", logins(&data, ids.logins_of)),
        ("folders above", folders_above(vault, top, ids.root)),
    ]
    .into_iter()
    .map(|(name, (outcome, text))| Line {
        name,
        outcome,
        text,
    })
    .collect()
}

type Verdict = (Outcome, String);

fn pass(text: impl Into<String>) -> Verdict {
    (Outcome::Pass, text.into())
}

fn fail(text: impl Into<String>) -> Verdict {
    (Outcome::Fail, text.into())
}

fn system(path: &Path) -> Verdict {
    let file = database(path);
    if file != Database::Present {
        return absent("system.db", file);
    }
    match look(path) {
        Ok(Look { damaged_ids: 0, .. }) => pass("system.db can be read and holds no damaged id"),
        Ok(Look { damaged_ids, .. }) => fail(format!(
            "system.db holds {damaged_ids} damaged ids; the devices and accounts they belong to cannot be used"
        )),
        Err(SystemError::Database(Error::NoDatabase)) => absent("system.db", Database::HalfMade),
        Err(SystemError::Database(Error::DatabaseNewer)) => {
            fail("system.db was written by a newer version; install that version of inkfoldmail")
        }
        Err(SystemError::OtherDatabase) => fail(
            "system.db is another database; do not delete it, and put the right file in its place",
        ),
        // SQLITE_CANTOPEN: no right to read it, or a log without its index.
        Err(SystemError::Database(Error::Sqlite { code })) if code & 0xff == 14 => fail(
            "system.db cannot be opened; run doctor as root. If that does not help, only the vault can read \
             the log beside it: start the vault. Delete no file beside it",
        ),
        // SQLITE_BUSY.
        Err(SystemError::Database(Error::Sqlite { code })) if code & 0xff == 5 => {
            fail("system.db was changing at each try; run doctor again")
        }
        Err(_) => absent("system.db", Database::Unreadable),
    }
}

fn login(file: Database) -> Verdict {
    if file == Database::Present {
        // Its content is `vault-auth`'s alone, and the line must not promise more.
        pass("auth/auth.db is there; only its length was checked")
    } else {
        absent("auth/auth.db", file)
    }
}

/// Why a database that is not whole fails. `name` is what its line calls it.
fn absent(name: &str, file: Database) -> Verdict {
    fail(match file {
        Database::Missing => {
            format!("{name} is missing; if this vault had accounts, restore a backup")
        }
        Database::HalfMade => format!(
            "{name} was never made whole: it holds nothing and may be removed if the vault is not running; if \
             this vault had accounts, restore a backup"
        ),
        Database::CutOff => {
            format!("{name} is cut off, and its log beside it is not empty; delete neither")
        }
        Database::Unreadable | Database::Present => format!(
            "{name} cannot be read; run doctor as root, and once more if the vault was just starting; \
             otherwise it is damaged. Delete no file beside it"
        ),
    })
}

fn account_databases(found: Option<Accounts>) -> Verdict {
    match found {
        None => fail(NO_ACCOUNTS),
        Some(Accounts {
            all,
            without_database: 0,
            ..
        }) => pass(format!(
            "each of the {all} accounts has its file; only the lengths were checked"
        )),
        Some(Accounts {
            all,
            without_database,
            ..
        }) => fail(format!(
            "{without_database} of {all} accounts have no usable account.db: it is missing, too short or cannot \
             be read"
        )),
    }
}

fn blob_directories(found: Option<Accounts>) -> Verdict {
    match found {
        None => fail(NO_ACCOUNTS),
        Some(Accounts {
            closed_directories: 0,
            ..
        }) => pass("every directory can be read"),
        Some(Accounts {
            closed_directories, ..
        }) => fail(format!(
            "{closed_directories} directories cannot be read; deleted mail behind them is never cleaned up"
        )),
    }
}

const NO_ACCOUNTS: &str = "the directory accounts is missing or cannot be read; run doctor as root";

/// (blocks free to a user, blocks) of the disk that holds `vault`, `None` if the call failed.
pub(crate) fn free(vault: &Path) -> Option<(u64, u64)> {
    let found = rustix::fs::statvfs(vault.as_os_str().as_bytes()).ok()?;
    Some((found.f_bavail, found.f_blocks))
}

fn room(space: Option<(u64, u64)>) -> Verdict {
    match space {
        Some((free, blocks)) if blocks != 0 => {
            if u128::from(free) * 10 < u128::from(blocks) {
                fail("less than a tenth of the disk of the vault's folder is free")
            } else {
                pass("at least a tenth of the disk of the vault's folder is free")
            }
        }
        _ => fail("the free space cannot be read"),
    }
}

/// The first cause that applies, and after it what a finished restore still means (SCR-078, decision 3).
fn backup(vault: &Path, now: Option<u64>) -> Verdict {
    let (outcome, mut text) = sets(vault, now);
    let closing = |folder: &str| fs::symlink_metadata(vault.join(folder).join("closing")).is_ok();
    if closing("data") || closing("auth") {
        text.push_str("; a restore has finished, and the next start of the vault ends every login");
    }
    (outcome, text)
}

fn sets(vault: &Path, now: Option<u64>) -> Verdict {
    match fs::symlink_metadata(vault.join("data/restoring")) {
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        _ => return fail("a restore did not finish; run the restore again"),
    }
    let Some(now) = now else {
        return fail("this machine's clock is before 1970");
    };
    let Some(found) = entries(&vault.join("backup")) else {
        return fail("the directory backup is missing or cannot be read; run doctor as root");
    };
    let aside: Vec<_> = found
        .iter()
        .filter(|entry| {
            let name = entry.file_name();
            name.as_encoded_bytes().starts_with(b"replaced-")
        })
        .collect();
    if !aside.is_empty() {
        return put_aside(&aside);
    }
    // By the name, not by a time of the file. A link is no set.
    let newest = found
        .iter()
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .filter_map(|entry| set_time(entry.file_name().to_str()?))
        .max();
    match newest {
        Some(made) if made > now => fail("the set's date is after this host's clock"),
        Some(made) if now - made < YOUNG_SECONDS => pass("a backup set is younger than 48 hours"),
        _ => fail("there is no backup set younger than 48 hours; make a backup"),
    }
}

/// The time that the name `backup-<YYYYMMDDThhmmssZ>` gives (SCR-078, S2), in seconds since 1970 UTC.
pub(crate) fn set_time(name: &str) -> Option<u64> {
    let stamp = name.strip_prefix("backup-")?.as_bytes();
    if stamp.len() != 16 || stamp[8] != b'T' || stamp[15] != b'Z' {
        return None;
    }
    let number = |from: usize, to: usize| {
        stamp[from..to].iter().try_fold(0, |sum: u64, digit| {
            digit
                .is_ascii_digit()
                .then(|| sum * 10 + u64::from(digit - b'0'))
        })
    };
    let (year, month, day) = (number(0, 4)?, number(4, 6)?, number(6, 8)?);
    let (hour, minute, second) = (number(9, 11)?, number(11, 13)?, number(13, 15)?);
    let leap = |year: u64| {
        u64::from(year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)))
    };
    let months = [31, 28 + leap(year), 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let before = usize::try_from(month.checked_sub(1)?).ok()?;
    let in_month = *months.get(before)?;
    if year < 1970 || !(1..=in_month).contains(&day) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let days = (1970..year).map(|year| 365 + leap(year)).sum::<u64>()
        + months.iter().take(before).sum::<u64>()
        + day
        - 1;
    Some(((days * 24 + hour) * 60 + minute) * 60 + second)
}

/// What a walk below the `replaced-*` folders may still do, and what it added up.
struct Budget {
    entries: usize,
    bytes: u64,
    /// Something was not looked at, so there is more than `bytes`.
    partly: bool,
}

impl Budget {
    /// Adds the lengths of the files at and below `path`. Links are not followed.
    fn add(&mut self, path: &Path, depth: u8) {
        let found = match fs::symlink_metadata(path) {
            Ok(found) => found,
            // A running restore removes files.
            Err(error) => {
                self.partly |= error.kind() != ErrorKind::NotFound;
                return;
            }
        };
        if found.is_file() {
            self.bytes = self.bytes.saturating_add(found.len());
        }
        if !found.is_dir() {
            return;
        }
        let listed = if depth > ASIDE_DEPTH {
            None
        } else {
            fs::read_dir(path).ok()
        };
        let Some(listed) = listed else {
            self.partly = true;
            return;
        };
        for entry in listed {
            let (Ok(entry), Some(left)) = (entry, self.entries.checked_sub(1)) else {
                self.partly = true;
                return;
            };
            self.entries = left;
            self.add(&entry.path(), depth + 1);
        }
    }
}

fn put_aside(aside: &[&DirEntry]) -> Verdict {
    let mut walk = Budget {
        entries: ASIDE_ENTRIES,
        bytes: 0,
        partly: false,
    };
    for entry in aside {
        walk.add(&entry.path(), 0);
    }
    let more = if walk.partly { "more than " } else { "" };
    fail(format!(
        "{} folders that a restore put aside lie in backup, {more}{} MiB; they may hold the only copy of newer \
         mail, so look before you remove them",
        aside.len(),
        walk.bytes.div_ceil(1 << 20)
    ))
}

/// SCR-104: `auth` belongs to `vault-auth`, mode 0700.
fn auth_rights(auth: &Path, owner: u32) -> Verdict {
    match fs::symlink_metadata(auth) {
        Ok(found) if !found.is_dir() => fail("auth is not a directory"),
        Ok(found) if found.permissions().mode() & 0o7777 != 0o700 => {
            fail("the directory auth must have the mode 0700")
        }
        Ok(found) if found.uid() != owner => fail("the directory auth must belong to vault-auth"),
        Ok(_) => pass("only vault-auth may enter the directory auth"),
        Err(_) => fail("the directory auth is missing or cannot be read; run doctor as root"),
    }
}

fn vault_folder(vault: &Path, root: u32) -> Verdict {
    match fs::symlink_metadata(vault) {
        Ok(found) if found.is_dir() && found.uid() == root && found.mode() & 0o022 == 0 => {
            pass("the vault's folder is root's and only root may write in it")
        }
        _ => {
            fail("the vault's folder must be a directory of root's that no other user can write in")
        }
    }
}

/// Whether every folder above `vault`, up to `top`, is root's, and only root may write in it. From the top down,
/// so that no link is followed on the way to the next one. A path that is not below `top` has nothing that
/// could be looked at, and is refused.
pub(crate) fn above_is_roots(vault: &Path, top: &Path, root: u32) -> io::Result<bool> {
    if !vault.starts_with(top) {
        return Ok(false);
    }
    let above: Vec<&Path> = vault
        .ancestors()
        .skip(1)
        .take_while(|folder| folder.starts_with(top))
        .collect();
    for folder in above.into_iter().rev() {
        let found = fs::symlink_metadata(folder)?;
        if !(found.is_dir() && found.uid() == root && found.mode() & 0o022 == 0) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn folders_above(vault: &Path, top: &Path, root: u32) -> Verdict {
    match above_is_roots(vault, top, root) {
        Ok(true) => {
            pass("every folder above the vault's folder is root's and only root may write in it")
        }
        Ok(false) => fail(
            "a folder above the vault's folder is not a folder of root's that only root may write in",
        ),
        Err(_) => fail("a folder above the vault's folder cannot be looked at"),
    }
}

fn backup_rights(backup: &Path, root: u32) -> Verdict {
    match fs::symlink_metadata(backup) {
        Ok(found) if found.is_dir() && found.uid() == root && found.mode() & 0o7777 == 0o700 => {
            pass("only root may enter the directory backup")
        }
        _ => fail("backup must be a directory of root's with the mode 0700"),
    }
}

/// Only "not there" passes, and only in a `data` that is a directory: whatever else cannot show that the old
/// folder is gone.
fn old_login_folder(data: &Path, data_is_dir: bool) -> Verdict {
    match fs::symlink_metadata(data.join("auth")) {
        Err(error) if data_is_dir && error.kind() == ErrorKind::NotFound => {
            pass("nothing is named data/auth")
        }
        _ => fail(
            "data/auth is there or cannot be looked at; the login records belong in auth, beside data",
        ),
    }
}

const NOT_LOOKED_THROUGH: &str = "data cannot be looked through; run doctor as root";

/// What is in a directory. `None` if it is none, by `symlink_metadata`, or cannot be listed.
fn entries(dir: &Path) -> Option<Vec<DirEntry>> {
    if !fs::symlink_metadata(dir).ok()?.is_dir() {
        return None;
    }
    fs::read_dir(dir).ok()?.collect::<io::Result<_>>().ok()
}

fn copies(data: &Path) -> Verdict {
    let named = |entries: &[DirEntry], prefixes: &[&str]| {
        entries
            .iter()
            .filter(|entry| {
                let name = entry.file_name();
                prefixes
                    .iter()
                    .any(|prefix| name.as_encoded_bytes().starts_with(prefix.as_bytes()))
            })
            .count()
    };
    let snapshots = data.join("snapshots");
    let found = entries(data).and_then(|top| {
        let sets = match fs::symlink_metadata(&snapshots) {
            Err(error) if error.kind() == ErrorKind::NotFound => 0,
            _ => named(&entries(&snapshots)?, &["backup-"]),
        };
        Some(named(&top, &["replaced-", "incoming-"]) + sets)
    });
    match found {
        Some(0) => pass("no backup and no restore folder lies in data"),
        Some(count) => fail(format!(
            "{count} folders of backups or restores lie in data; they belong in backup"
        )),
        None => fail(NOT_LOOKED_THROUGH),
    }
}

fn logins(data: &Path, logins_of: u32) -> Verdict {
    let found = entries(data).and_then(|top| {
        let mut count = 0;
        for entry in top {
            // Of a link, the owner of the link. A running vault removes files.
            match entry.metadata() {
                Ok(found) => count += usize::from(found.uid() == logins_of),
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(_) => return None,
            }
        }
        Some(count)
    });
    match found {
        Some(0) => pass("nothing directly in data belongs to vault-auth"),
        Some(count) => fail(format!(
            "{count} entries in data belong to vault-auth; that is the login folder under another name"
        )),
        None => fail(NOT_LOOKED_THROUGH),
    }
}

fn owners(strangers: Option<usize>) -> Verdict {
    match strangers {
        Some(0) => pass("system.db and all that is in accounts belong to vault-core"),
        Some(count) => fail(format!(
            "{count} files or directories do not belong to vault-core, though system.db and all that is in \
             accounts must"
        )),
        None => fail("not every file in accounts could be looked at; run doctor as root"),
    }
}

/// How many of the entries that must belong to `owner` do not: `system.db` with its two side files, `accounts`
/// and everything in it. `None` if `accounts` is no directory or an entry cannot be looked at. Links are not followed.
/// What is root's by design (SCR-078) lies elsewhere, so an entry of root's counts here too.
pub(crate) fn strangers(data: &Path, owner: u32) -> Option<usize> {
    // A link in its place is not looked through, so nothing in it would be counted.
    fs::symlink_metadata(data.join("accounts"))
        .ok()
        .filter(Metadata::is_dir)?;
    let mut open = ["accounts", "system.db", "system.db-wal", "system.db-shm"]
        .map(|name| data.join(name))
        .to_vec();
    let mut count = 0;
    while let Some(path) = open.pop() {
        match fs::symlink_metadata(&path) {
            // A running vault makes and removes files, and a missing `system.db` has a line of its own.
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(_) => return None,
            Ok(found) => {
                count += usize::from(found.uid() != owner);
                if found.is_dir() {
                    match fs::read_dir(&path) {
                        Err(error) if error.kind() == ErrorKind::NotFound => {}
                        entries => {
                            for entry in entries.ok()? {
                                open.push(entry.ok()?.path());
                            }
                        }
                    }
                }
            }
        }
    }
    Some(count)
}

/// Not through a link: the vault makes none, and one could lead anywhere.
fn database(path: &Path) -> Database {
    match fs::symlink_metadata(path) {
        Ok(found) if !found.is_file() => Database::Unreadable,
        Ok(found) if found.len() >= HEADER => Database::Present,
        Ok(_) => {
            let mut log = path.as_os_str().to_owned();
            log.push("-wal");
            match fs::symlink_metadata(log) {
                Ok(log) if log.len() > 0 => Database::CutOff,
                Err(error) if error.kind() != ErrorKind::NotFound => Database::Unreadable,
                _ => Database::HalfMade,
            }
        }
        Err(error) if error.kind() == ErrorKind::NotFound => Database::Missing,
        Err(_) => Database::Unreadable,
    }
}

/// `None` if the directory cannot be listed, or not by its owner.
fn accounts(dir: &Path) -> Option<Accounts> {
    let mut found = Accounts::default();
    if !may_list(&fs::symlink_metadata(dir).ok()?) {
        return None;
    }
    for entry in fs::read_dir(dir).ok()? {
        let entry = entry.ok()?;
        let account = entry.metadata().ok()?;
        if !account.is_dir() {
            continue;
        }
        found.all += 1;
        if !may_list(&account) {
            found.without_database += 1;
            found.closed_directories += 1;
            continue;
        }
        if database(&entry.path().join("account.db")) != Database::Present {
            found.without_database += 1;
        }
        found.closed_directories += closed(&entry.path().join("blobs"), 0);
    }
    Some(found)
}

/// How many directories a sweep of the store would fail at, from this one down: `blobs/<aa>/<bb>` and
/// `blobs/tmp`. It passes over every other name, and over what is not there.
fn closed(dir: &Path, depth: u8) -> usize {
    let entries = match fs::symlink_metadata(dir) {
        Err(error) if error.kind() == ErrorKind::NotFound => return 0,
        Ok(found) if may_list(&found) => fs::read_dir(dir),
        _ => return 1,
    };
    let Ok(entries) = entries else { return 1 };
    if depth == 2 {
        return 0;
    }
    let mut count = 0;
    for entry in entries {
        let Ok(entry) = entry else { return count + 1 };
        let name = entry.file_name();
        let is_tmp = depth == 0 && name == "tmp";
        let is_byte = name.len() == 2
            && name
                .as_encoded_bytes()
                .iter()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
        if (is_tmp || is_byte) && entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            count += closed(&entry.path(), if is_tmp { 2 } else { depth + 1 });
        }
    }
    count
}

/// By its rights, because root, who may run this, can list a directory that the vault cannot.
fn may_list(found: &Metadata) -> bool {
    found.is_dir() && found.permissions().mode() & 0o500 == 0o500
}
