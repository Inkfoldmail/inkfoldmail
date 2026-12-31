//! The start of the process from step 4 on (card T20d1a; SCR-074, part 1), and its life until a task ends. A step that
//! fails is followed by no later one. Before the log a refusal is one line; from the keys on it is a line of the log.

use std::fs::{self, File, TryLockError};
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime};

use inkfold_config::Link;
use inkfold_obs::{error, log_to_stderr, refuse, warn};
use inkfold_store::{AccountStore, AccountUuid, SweepAccount};
use inkfold_tenancy::Error;
use inkfold_tenancy::system::{SystemDb, SystemError};
use tokio::runtime::{Builder, Runtime};
use tokio::task::JoinSet;

use crate::databases::PoolDatabases;
use crate::health::{self, Health, State};
use crate::reserve::{self, Fill};
use crate::unlock;
use crate::upkeep::{self, Sweeper};

#[cfg(test)]
mod fixtures;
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

/// Everything after step 2, as values with the input for keys, so that a test can start in a temporary directory.
pub struct Setup {
    /// The vault's `/data`, which must exist.
    pub data: PathBuf,
    /// The directory of the health socket, which the deployment has made.
    pub health: PathBuf,
    /// The group that directory must have.
    pub operator_group: u32,
    pub link: Link,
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
    // Step 4, the sandbox, is card T28e's.
    step("sandbox");
    if log_to_stderr(NAME).is_err() {
        return refuse(NAME, "the log did not start");
    }
    unlock::log_marker();
    warn!("vault-core runs without a sandbox");
    step("log");
    if let Err(locked) = unlock::unlock(keys, &setup.link) {
        locked.log();
        return ExitCode::FAILURE;
    }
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
    if there(&setup.data.join("closing")) {
        return Refusal::RestoreNotClosed.end();
    }
    if reserve::not_plain(&setup.data) {
        return Refusal::ReserveNotPlain.end();
    }
    step("marks");
    let Ok(runtime) = Builder::new_current_thread().enable_all().build() else {
        return Refusal::Runtime.end();
    };
    serve(&runtime, limit, setup);
    // Dropped in the usual way it would wait for a blocking call that may never return.
    runtime.shutdown_background();
    ExitCode::FAILURE
}

/// Steps 7d to 9, and the life of the process. It returns when the process has to end.
fn serve(runtime: &Runtime, limit: u64, setup: &Setup) {
    runtime.block_on(async {
        let health = Arc::new(Health::new());
        let Some(listener) = health::bind(&setup.health) else {
            return Refusal::HealthSocket.log();
        };
        let mut tasks = JoinSet::new();
        tasks.spawn(health::serve(listener, Arc::clone(&health)));
        step("health");
        let (data, clock, pause) = (setup.data.clone(), setup.clock, setup.busy_pause);
        // On a thread of its own, so that health answers meanwhile.
        let opened =
            tokio::task::spawn_blocking(move || open_or_make_room(&data, limit, clock, pause));
        let opened = match opened.await {
            Ok(Ok(opened)) => opened,
            Ok(Err(refusal)) => return refusal.log(),
            Err(_) => return Refusal::Opening.log(),
        };
        health.set(State::Serving);
        step("serving");
        let Opened {
            system,
            databases,
            store,
            sweep,
        } = opened;
        // The end of the process closes the databases: nothing here waits for a call into them.
        std::mem::forget((Arc::clone(&system), databases.clone(), store));
        tasks.spawn(upkeep::idle(
            move || databases.close_idle(),
            setup.clock,
            setup.idle_every,
            setup.look,
            Arc::clone(&health),
        ));
        let sweeper = Sweeper {
            data: setup.data.clone(),
            sweep,
            accounts: Box::new(move || {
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

/// What steps 7e to 7h have opened. Card T20d2 takes them from here.
struct Opened {
    system: Arc<SystemDb>,
    databases: PoolDatabases,
    store: Arc<AccountStore>,
    sweep: SweepAccount,
}

/// Why a start ends, from step 7 on. Each has its own line, which is a constant.
#[derive(Clone, Copy, Debug)]
enum Refusal {
    FilesLimit(u64),
    DataHeld,
    DataLock,
    SocketDirectory,
    SocketDirectoryHeld,
    SocketDirectoryLock,
    RestoreUnfinished,
    RestoreNotClosed,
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
        );
    }

    /// Whether a full disk could be the reason.
    fn may_be_the_disk(self) -> bool {
        !matches!(
            self,
            Self::SystemMissing | Self::SystemNewer | Self::SystemOther
        )
    }

    fn end(self) -> ExitCode {
        self.log();
        ExitCode::FAILURE
    }
}

/// Steps 7e to 7h. Blocks.
fn open(
    data: &Path,
    limit: u64,
    clock: fn() -> Duration,
    pause: Duration,
) -> Result<Opened, Refusal> {
    let data = fs::canonicalize(data).map_err(|_| Refusal::DataResolve)?;
    step("system");
    let system = system_database(&data.join("system.db"), pause)?;
    step("damaged");
    let damaged = system.damaged().map_err(|error| system_refusal(&error))?;
    if damaged.ids > 0 || damaged.intents > 0 {
        warn!(
            "rows of the system database are damaged",
            ids = damaged.ids,
            intents = damaged.intents
        );
    }
    // Step 7g for the account databases waits for a call that lists the accounts (T20, OP-23): one that is not
    // migrated is found at its first lease.
    step("open");
    let databases = PoolDatabases::open(limit, &data, clock).ok_or(Refusal::Pool)?;
    let store = AccountStore::new(&data, databases.clone()).map_err(|_| Refusal::Store)?;
    let sweep = SweepAccount::made_by_vault_core(Arc::clone(&store));
    Ok(Opened {
        system: Arc::new(system),
        databases,
        store,
        sweep,
    })
}

/// A start on a full disk (T20d1, "A start on a full disk"): a step that fails for another reason than a missing, newer
/// or foreign database gives the reserve up, if the disk is short of room, and steps 7e to 7h run once more.
fn open_or_make_room(
    data: &Path,
    limit: u64,
    clock: fn() -> Duration,
    pause: Duration,
) -> Result<Opened, Refusal> {
    open(data, limit, clock, pause).or_else(|refusal| {
        if refusal.may_be_the_disk()
            && reserve::short_of_room(reserve::free(data))
            && reserve::delete(data)
        {
            warn!("the disk is full: the reserve is given up to open the databases");
            open(data, limit, clock, pause)
        } else {
            Err(refusal)
        }
    })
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
                // `open` calls a file without a version of `system.db` missing, also one that holds something.
                let holds = fs::metadata(path).is_ok_and(|found| found.len() >= HEADER);
                return Err(match system_refusal(&error) {
                    Refusal::SystemMissing if holds => Refusal::SystemOther,
                    refusal => refusal,
                });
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

/// Whether something has this name. What cannot be looked at counts as there.
fn there(path: &Path) -> bool {
    !matches!(fs::symlink_metadata(path), Err(error) if error.kind() == ErrorKind::NotFound)
}
