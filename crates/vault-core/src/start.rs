//! The start of the process from step 4 on (card T20d1a; SCR-074, part 1), and its life until a task ends. A step that
//! fails is followed by no later one. Before the log a refusal is one line; from the keys on it is a line of the log.

use std::fs::{self, File, TryLockError};
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use inkfold_config::Link;
use inkfold_obs::{error, log_to_stderr, refuse, warn};
use inkfold_signed::ed25519::SigningKey;
use inkfold_store::{AccountStore, AccountUuid, InsertDelivery, SweepAccount, database_path};
use inkfold_tenancy::system::{AccountId, SystemAfterRestore, SystemDb, SystemError};
use inkfold_tenancy::{Error, Migration, UpgradeError, remove_old_sets, upgrade_all};
use tokio::runtime::{Builder, Runtime};
use tokio::task::JoinSet;

use crate::databases::PoolDatabases;
use crate::directory::{Directories, Issuing};
use crate::edge_link::{self, Key, Lines, Socket, Unbound};
use crate::health::{self, Health, State};
use crate::reserve::{self, Fill};
use crate::unlock;
use crate::upkeep::{self, Sweeper};

#[cfg(test)]
pub mod fixtures;
#[cfg(test)]
pub mod tests;

/// The name of the binary, in the log and in a refusal.
pub const NAME: &str = "vault-core";
/// "`RLIMIT_NOFILE ≥ 8192`" (B5.5).
const OPEN_FILES: u64 = 8192;
/// The length of the header of a database: a shorter file is none.
const HEADER: u64 = 100;
/// How often `system.db` is opened while it is busy (T20, OP-30).
const TRIES: u32 = 5;
/// The migrations of an account database. There is version 1 alone, which *create* of the store makes, so this file is
/// never run (SCR-038, decision 1).
const ACCOUNT: [Migration<'_>; 1] = [Migration {
    version: 1,
    sql: include_str!("../../../spec/account.sql"),
}];

/// Everything after step 2, as values with the input for keys, so that a test can start in a temporary directory.
pub struct Setup {
    /// The vault's `/data`, which must exist.
    pub data: PathBuf,
    /// The directory of the health socket, which the deployment has made.
    pub health: PathBuf,
    /// The group that directory must have.
    pub operator_group: u32,
    pub link: Link,
    /// Both from the configuration, for the Directory.
    pub install_id: [u8; 16],
    /// `vault.directory_key`.
    pub directory_key: [u8; 32],
    /// The clock of the pool and of the idle timer: one that goes on while the host sleeps.
    pub clock: fn() -> Duration,
    /// How often idle accounts are closed.
    pub idle_every: Duration,
    /// How long a call may take before it is reported.
    pub look: Duration,
    /// Between two tries of a busy `system.db`.
    pub busy_pause: Duration,
    /// The wall clock, by which the sweep judges what is old.
    pub wall: fn() -> SystemTime,
    /// Between two sweeps of all accounts.
    pub sweep_every: Duration,
    /// The bytes of the reserve file.
    pub random: Fill,
}

/// Where a test stops the process, to kill it, or to make a task of it end. Nothing outside the tests.
pub fn step(name: &str) {
    #[cfg(test)]
    tests::step(name);
    #[cfg(not(test))]
    let _ = name;
}

/// Steps 4 to 9. It comes back only when the process has to end, and the reason is written by then.
pub fn run(setup: &Setup, keys: File) -> ExitCode {
    // Step 4, the sandbox, is made by `main`, before this.
    step("sandbox");
    if log_to_stderr(NAME).is_err() {
        return refuse(NAME, "the log did not start");
    }
    unlock::log_marker();
    crate::sandbox::log_in_force();
    step("log");
    // Step 6 hands both keys on to step 8.
    let keys = match unlock::unlock(keys, &setup.link, &setup.directory_key) {
        Ok(keys) => keys,
        Err(locked) => {
            locked.log();
            return ExitCode::FAILURE;
        }
    };
    after_the_keys(setup, keys)
}

/// From step 7 on.
fn after_the_keys(setup: &Setup, keys: (Key, SigningKey)) -> ExitCode {
    step("unlock");
    let limit = open_files();
    if limit < OPEN_FILES {
        return Refusal::FilesLimit(limit).end();
    }
    step("files");
    // Both are held until the process ends (SCR-078, S1), and no file is touched before (SCR-059, S3).
    let held = match lock(&setup.data, &setup.health, setup.operator_group) {
        Ok(held) => held,
        Err(refusal) => return refusal.end(),
    };
    // The kernel frees them with the process, so no way out of here gives them up before.
    std::mem::forget(held);
    step("lock");
    if there(&setup.data.join("restoring")) {
        return Refusal::RestoreUnfinished.end();
    }
    // The other marks of a restore: a plain file or nothing. `closing` is closed in `Opening::open`.
    if !absent_or_plain(&setup.data.join("closing")) {
        return Refusal::RestoreNotClosed.end();
    }
    if ["restored", "routes-unconfirmed"]
        .iter()
        .any(|mark| !absent_or_plain(&setup.data.join(mark)))
    {
        return Refusal::MarkNotPlain.end();
    }
    if reserve::not_plain(&setup.data) {
        return Refusal::ReserveNotPlain.end();
    }
    step("marks");
    let Ok(runtime) = Builder::new_current_thread().enable_all().build() else {
        return Refusal::Runtime.end();
    };
    serve(&runtime, limit, setup, keys);
    // Dropped in the usual way it would wait for a blocking call that may never return.
    runtime.shutdown_background();
    ExitCode::FAILURE
}

/// Steps 7d to 9, and the life of the process. It returns when the process has to end.
fn serve(runtime: &Runtime, limit: u64, setup: &Setup, (key, directory): (Key, SigningKey)) {
    runtime.block_on(async {
        let health = Arc::new(Health::new());
        let Some(listener) = health::bind(&setup.health) else {
            return Refusal::HealthSocket.log();
        };
        let mut tasks = JoinSet::new();
        tasks.spawn(health::serve(listener, Arc::clone(&health)));
        step("health");
        let opening = Opening {
            data: setup.data.clone(),
            limit,
            clock: setup.clock,
            pause: setup.busy_pause,
            wall: setup.wall,
            random: setup.random,
            health: Arc::clone(&health),
        };
        // On a thread of its own, so that health answers meanwhile.
        let opened = tokio::task::spawn_blocking(move || opening.open_or_make_room());
        let opened = match opened.await {
            Ok(Ok(opened)) => opened,
            Ok(Err(refusal)) => return refusal.log(),
            Err(_) => return Refusal::Opening.log(),
        };
        let Opened {
            data,
            system,
            databases,
            store,
            sweep,
            insert,
            ..
        } = opened;
        // Step 8: only here, after every account is migrated and a restore is closed, does the link listen. The order
        // of `Opening::open` stays: migrate, close, then listen here.
        let lines = Lines::new(setup.clock);
        let socket = match Socket::bind(&setup.link, key, Arc::clone(&lines)) {
            Ok(socket) => socket,
            Err(Unbound::Refused) => return Refusal::LinkRefused.log(),
            Err(Unbound::NoSocket) => return Refusal::LinkSocket.log(),
        };
        health.set(State::Serving);
        step("serving");
        let own = Directories(Arc::new(Issuing {
            system: Arc::clone(&system),
            key: directory,
            install_id: setup.install_id,
            mark: data.join("routes-unconfirmed"),
            wall: Box::new(setup.wall),
            clock: Box::new(setup.clock),
            lines,
        }));
        tasks.spawn(async move {
            step("link");
            edge_link::serve(socket, insert, &own).await;
        });
        // The end of the process closes the databases: nothing here waits for a call into them.
        std::mem::forget((Arc::clone(&system), databases.clone(), store));
        tasks.spawn(upkeep::idle(
            move || databases.close_idle(),
            setup.clock,
            setup.idle_every,
            setup.look,
            Arc::clone(&health),
        ));
        let wall = setup.wall;
        let sweeper = Sweeper {
            data: setup.data.clone(),
            sweep,
            // Once after the start and once a day, "with the old sets" (T20, OP-30).
            accounts: Box::new(move || {
                remove_old(&data, wall);
                let ids = system.account_ids().ok()?;
                Some(ids.into_iter().map(|id| AccountUuid(id.0)).collect())
            }),
            wall: setup.wall,
            clock: setup.clock,
            free: reserve::free,
            random: setup.random,
            routine_at: None,
            progress: Arc::default(),
        };
        tasks.spawn(upkeep::sweeps(
            sweeper,
            setup.sweep_every,
            setup.look,
            health,
        ));
        // None of them ends by itself.
        tasks.join_next().await;
        error!("a task of the process ended");
    });
}

/// Seconds since 1970. A clock before that gives 0, at which nothing is old.
fn seconds(wall: fn() -> SystemTime) -> i64 {
    let since = wall().duration_since(UNIX_EPOCH).unwrap_or_default();
    i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
}

/// Deletes the sets of an upgrade that are 35 days old (B5.5). `data` is the path without links.
fn remove_old(data: &Path, wall: fn() -> SystemTime) {
    match remove_old_sets(data, seconds(wall)) {
        Ok(0) => {}
        Ok(future) => warn!("copies of the databases have a time to come", sets = future),
        Err(_) => warn!("the old copies of the databases cannot be removed"),
    }
}

/// What steps 7e to 7h have opened.
struct Opened {
    /// Without links.
    data: PathBuf,
    insert: InsertDelivery,
    system: Arc<SystemDb>,
    databases: PoolDatabases,
    store: Arc<AccountStore>,
    sweep: SweepAccount,
    /// The mark `restored` is there. Nothing reads it yet.
    #[cfg_attr(not(test), expect(dead_code, reason = "a later card of T30 reads it"))]
    restored: bool,
    /// The mark `routes-unconfirmed` is there. Nothing reads it yet.
    #[cfg_attr(not(test), expect(dead_code, reason = "a later card of T30 reads it"))]
    routes_unconfirmed: bool,
}

/// Why a start ends, from step 7 on. Each has its own line, which is a constant.
#[derive(Clone, Copy)]
enum Refusal {
    FilesLimit(u64),
    DataHeld,
    DataLock,
    SocketDirectory,
    SocketDirectoryHeld,
    SocketDirectoryLock,
    RestoreUnfinished,
    RestoreNotClosed,
    MarkNotPlain,
    ReserveNotPlain,
    Runtime,
    HealthSocket,
    DataResolve,
    SystemBusy,
    SystemMissing,
    SystemNewer,
    Older,
    SystemReadOnly,
    SystemOther,
    /// With the code of `SQLite`, where no other line says what is wrong.
    SystemFailed(Option<i32>),
    Pool,
    Store,
    Opening,
    /// This and the next are the only lines of this program that name an account, by its id (card T32b2).
    AccountUnreadable(Named),
    AccountCopy(Named),
    SystemCopy,
    SetRename,
    AccountNewer,
    /// With the code of `SQLite`, if there is one.
    Upgrade(Option<i32>),
    LinkRefused,
    LinkSocket,
}

inkfold_obs::claim_carries_no_mail_data! {
    #[derive(Clone, Copy)]
    pub struct Named([u8; 16]);
}

/// One `error!` for each arm, whose message the log takes as a literal only.
macro_rules! lines {
    ($refusal:expr, $($variant:pat => $line:literal $(, $key:ident = $value:expr)?;)*) => {
        match $refusal {
            $($variant => error!(concat!("refusing to start: ", $line) $(, $key = $value)?),)*
        }
    };
}

impl Refusal {
    fn log(self) {
        lines!(self,
            Self::FilesLimit(limit) => "too few open files are allowed", limit = limit;
            Self::DataHeld => "another process holds the data directory";
            Self::DataLock => "the data directory cannot be locked";
            Self::SocketDirectory => "the socket's directory is not as it must be";
            Self::SocketDirectoryHeld => "another process holds the socket's directory";
            Self::SocketDirectoryLock => "the socket's directory cannot be locked";
            Self::RestoreUnfinished => "a restore is not finished";
            Self::RestoreNotClosed => "a restore is not closed";
            Self::MarkNotPlain => "a mark of a restore is not a plain file";
            Self::ReserveNotPlain => "the reserve is not a plain file";
            Self::Runtime => "the system gives no runtime";
            Self::HealthSocket => "the health socket cannot be made";
            Self::DataResolve => "the data directory cannot be resolved";
            Self::SystemBusy => "the system database is busy";
            Self::SystemMissing => "the system database is missing";
            Self::SystemNewer => "the system database is newer than this version";
            Self::Older => "a database is older than this version";
            Self::SystemReadOnly => "the system database cannot be written";
            Self::SystemOther => "the file of the system database is another database";
            Self::SystemFailed(Some(code)) => "the system database cannot be opened", code = code;
            Self::SystemFailed(None) => "the system database cannot be opened";
            Self::Pool => "the pool of the account databases cannot be made";
            Self::Store => "the store of the accounts cannot be made";
            Self::Opening => "the opening of the databases ended";
            Self::AccountUnreadable(id) => "the database of an account cannot be read", account = id;
            Self::AccountCopy(id) => "the copy of the database of an account failed its check", account = id;
            Self::SystemCopy => "the copy of the system database failed its check";
            Self::SetRename => "a set of copies cannot be renamed";
            Self::AccountNewer => "the database of an account is newer than this version";
            Self::Upgrade(Some(code)) => "the databases cannot be brought to this version", code = code;
            Self::Upgrade(None) => "the databases cannot be brought to this version";
            Self::LinkRefused => "the certificates of the link cannot be used";
            Self::LinkSocket => "the link cannot listen";
        );
    }

    /// Whether a full disk could be the reason.
    fn may_be_the_disk(self) -> bool {
        !matches!(
            self,
            Self::SystemMissing | Self::SystemNewer | Self::SystemOther | Self::AccountNewer
        )
    }

    fn end(self) -> ExitCode {
        self.log();
        ExitCode::FAILURE
    }
}

/// What steps 7e to 7h take.
struct Opening {
    data: PathBuf,
    limit: u64,
    clock: fn() -> Duration,
    pause: Duration,
    wall: fn() -> SystemTime,
    random: Fill,
    health: Arc<Health>,
}

impl Opening {
    /// Steps 7e to 7h. Blocks. The caller holds the lock of `/data` (step 7b), as `upgrade_all` requires.
    fn open(&self) -> Result<Opened, Refusal> {
        let data = fs::canonicalize(&self.data).map_err(|_| Refusal::DataResolve)?;
        step("upgrade");
        self.upgrade(&data)?;
        step("system");
        let system = system_database(&data.join("system.db"), self.pause)?;
        // SCR-078, R1 and R6: after the migration and before anybody is listened to.
        close_after_restore(&data, &system)?;
        step("damaged");
        let damaged = system.damaged().map_err(|error| system_refusal(&error))?;
        if damaged.ids > 0 || damaged.intents > 0 {
            warn!(
                "rows of the system database are damaged",
                ids = damaged.ids,
                intents = damaged.intents
            );
        }
        step("open");
        let databases = PoolDatabases::open(self.limit, &data, self.clock).ok_or(Refusal::Pool)?;
        let store =
            AccountStore::new(&data, seam(databases.clone(), &data)).map_err(|_| Refusal::Store)?;
        let sweep = SweepAccount::made_by_vault_core(Arc::clone(&store));
        // Made here alone, with the one source of random bytes (SCR-110, decision 3).
        let random = self.random;
        let insert = InsertDelivery::made_by_vault_core(Arc::clone(&store), move || {
            let mut name = [0; 16];
            random(&mut name).then_some(name)
        });
        Ok(Opened {
            data,
            system: Arc::new(system),
            databases,
            store,
            sweep,
            insert,
            restored: there(&self.data.join("restored")),
            routes_unconfirmed: there(&self.data.join("routes-unconfirmed")),
        })
    }

    /// Step 7g: the five steps of SCR-072, change 6. A busy database is tried again (T20, OP-30).
    fn upgrade(&self, data: &Path) -> Result<(), Refusal> {
        let account = |id: &AccountId| database_path(data, AccountUuid(id.0));
        let mut progress = |done, all| {
            self.health.migrating(done, all);
            step(if done == 0 { "migrating" } else { "migrated" });
        };
        let mut tries = 1;
        let report = loop {
            let now = seconds(self.wall);
            match upgrade_all(data, &account, &ACCOUNT, now, &mut progress) {
                Ok(report) => break report,
                Err(UpgradeError::System(error)) if is_busy(&error) && tries < TRIES => {
                    tries += 1;
                    thread::sleep(self.pause);
                }
                Err(error) => return Err(upgrade_refusal(&error, &data.join("system.db"))),
            }
        };
        if report.migrated > 0 || report.unreadable > 0 {
            warn!(
                "the databases were checked",
                migrated = report.migrated,
                unreadable = report.unreadable
            );
        }
        Ok(())
    }

    /// A start on a full disk (T20d1, "A start on a full disk"): a step that fails for another reason than a missing,
    /// newer or foreign database gives the reserve up, if the disk is short of room, and steps 7e to 7h run once more.
    fn open_or_make_room(&self) -> Result<Opened, Refusal> {
        self.open().or_else(|refusal| {
            if refusal.may_be_the_disk()
                && reserve::short_of_room(reserve::free(&self.data))
                && reserve::delete(&self.data)
            {
                warn!("the disk is full: the reserve is given up to open the databases");
                self.open()
            } else {
                Err(refusal)
            }
        })
    }
}

fn upgrade_refusal(error: &UpgradeError, system: &Path) -> Refusal {
    match error {
        UpgradeError::Unreadable(id) => Refusal::AccountUnreadable(Named(id.0)),
        UpgradeError::BadCopy(Some(id)) => Refusal::AccountCopy(Named(id.0)),
        UpgradeError::BadCopy(None) => Refusal::SystemCopy,
        UpgradeError::Rename(_) => Refusal::SetRename,
        UpgradeError::System(error) if is_busy(error) => Refusal::SystemBusy,
        // The call does not say which database failed. `open` changes nothing, and says what is wrong with `system.db`.
        UpgradeError::System(error) => match SystemDb::open(system) {
            Ok(_) | Err(SystemError::NotMigrated) => match error {
                SystemError::Database(Error::DatabaseNewer) => Refusal::AccountNewer,
                SystemError::Database(Error::Sqlite { code }) => Refusal::Upgrade(Some(*code)),
                _ => Refusal::Upgrade(None),
            },
            Err(found) => open_refusal(&found, system),
        },
    }
}

/// What `open` of `system.db` said.
fn open_refusal(error: &SystemError, path: &Path) -> Refusal {
    // `open` calls a file without a version of `system.db` missing, also one that holds something.
    let holds = fs::metadata(path).is_ok_and(|found| found.len() >= HEADER);
    match system_refusal(error) {
        Refusal::SystemMissing if holds => Refusal::SystemOther,
        refusal => refusal,
    }
}

/// The store's way to the account databases. A test can hold a lease back, and hear when one is dropped.
#[cfg(not(test))]
fn seam(databases: PoolDatabases, _: &Path) -> impl inkfold_store::Databases + 'static {
    databases
}
#[cfg(test)]
use tests::seam;

/// Closes what a restore has brought back, if `data` has the mark `closing`. The mark goes only after the closing is on
/// disk, so a stop in between leads to the same closing again, which changes nothing.
fn close_after_restore(data: &Path, system: &SystemDb) -> Result<(), Refusal> {
    let refused = |_| Refusal::RestoreNotClosed;
    let Some(mark) = SystemAfterRestore::found(data).map_err(refused)? else {
        return Ok(());
    };
    system
        .close_all(&mark)
        .map_err(|_| Refusal::RestoreNotClosed)?;
    step("closed");
    mark.finish().map_err(refused)
}

/// Opens `system.db`, which must be there, and tries again while it is busy (T32c1's handoff).
fn system_database(path: &Path, pause: Duration) -> Result<SystemDb, Refusal> {
    let mut tries = 1;
    loop {
        match SystemDb::open(path) {
            Ok(system) => return Ok(system),
            Err(error) if is_busy(&error) && tries < TRIES => {
                tries += 1;
                thread::sleep(pause);
            }
            Err(error) => {
                return Err(open_refusal(&error, path));
            }
        }
    }
}

/// An extended code has the primary one in its low byte: 5 is `SQLITE_BUSY`.
fn is_busy(error: &SystemError) -> bool {
    matches!(error, SystemError::Database(Error::Busy))
        || matches!(error, SystemError::Database(Error::Sqlite { code }) if code & 0xff == 5)
}

fn system_refusal(error: &SystemError) -> Refusal {
    if is_busy(error) {
        return Refusal::SystemBusy;
    }
    match error {
        SystemError::Database(Error::NoDatabase) => Refusal::SystemMissing,
        SystemError::Database(Error::DatabaseNewer) => Refusal::SystemNewer,
        SystemError::NotMigrated => Refusal::Older,
        SystemError::ReadOnly => Refusal::SystemReadOnly,
        SystemError::OtherDatabase => Refusal::SystemOther,
        SystemError::Database(Error::Sqlite { code }) => Refusal::SystemFailed(Some(*code)),
        _ => Refusal::SystemFailed(None),
    }
}

/// The soft limit of open files. `None` is no limit.
fn open_files() -> u64 {
    let limit = rustix::process::getrlimit(rustix::process::Resource::Nofile);
    limit.current.unwrap_or(u64::MAX)
}

/// Step 7b: the two locks, and the check of the socket's directory (SCR-059, S2 and S3).
fn lock(data: &Path, health: &Path, operator_group: u32) -> Result<[File; 2], Refusal> {
    let data = locked(data).map_err(|error| match error {
        TryLockError::WouldBlock => Refusal::DataHeld,
        TryLockError::Error(_) => Refusal::DataLock,
    })?;
    let found = socket_directory(health, operator_group).ok_or(Refusal::SocketDirectory)?;
    let health_lock = locked(health).map_err(|error| match error {
        TryLockError::WouldBlock => Refusal::SocketDirectoryHeld,
        TryLockError::Error(_) => Refusal::SocketDirectoryLock,
    })?;
    // The lock has to be on the directory that was looked at, not on one that lies there since.
    let locked = health_lock.metadata().map(|m| (m.dev(), m.ino()));
    if locked.ok() != Some(found) {
        return Err(Refusal::SocketDirectory);
    }
    Ok([data, health_lock])
}

/// Which directory it is, if it is as it must be. Follows no link.
fn socket_directory(path: &Path, operator_group: u32) -> Option<(u64, u64)> {
    let found = fs::symlink_metadata(path).ok()?;
    let as_it_must_be = found.is_dir()
        && found.uid() == rustix::process::geteuid().as_raw()
        && found.gid() == operator_group
        && found.mode() & 0o7777 == 0o710;
    as_it_must_be.then(|| (found.dev(), found.ino()))
}

/// The directory, open and locked.
fn locked(path: &Path) -> Result<File, TryLockError> {
    let directory = File::open(path).map_err(TryLockError::Error)?;
    if !directory.metadata().map_err(TryLockError::Error)?.is_dir() {
        return Err(TryLockError::Error(ErrorKind::NotADirectory.into()));
    }
    directory.try_lock()?;
    Ok(directory)
}

/// Whether the name is free or that of a plain file. No link is followed, and what cannot be looked at is neither.
fn absent_or_plain(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(found) => found.is_file(),
        Err(error) => error.kind() == ErrorKind::NotFound,
    }
}

/// Whether something has this name. What cannot be looked at counts as there.
pub fn there(path: &Path) -> bool {
    !matches!(fs::symlink_metadata(path), Err(error) if error.kind() == ErrorKind::NotFound)
}
