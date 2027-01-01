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
use inkfold_obs::{error, info, log_to_stderr, refuse, warn};
use inkfold_signed::ed25519::SigningKey;
use inkfold_store::{AccountStore, AccountUuid, InsertDelivery, SweepAccount, database_path};
use inkfold_tenancy::system::{AccountId, SystemAfterRestore, SystemDb, SystemError};
use inkfold_tenancy::{Error, Migration, UpgradeError, remove_old_sets, upgrade_all};
use tokio::runtime::{Builder, Runtime};
use tokio::task::JoinSet;
use tokio::time::sleep;

#[cfg(feature = "test-install")]
use crate::clients::{self, Clients};
use crate::databases::PoolDatabases;
use crate::directory::{Directories, Issuing};
#[cfg(feature = "test-install")]
use crate::edge_link::enrolment::{Live, Track};
use crate::edge_link::{self, Key, Lines, Socket, Unbound};
use crate::health::{self, Health, State};
use crate::reserve::{self, Fill};
use crate::unlock;
use crate::upkeep::{self, Sweeper};
#[cfg(feature = "test-install")]
use inkfold_obs::Registry;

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
/// Between two tries to bind a link that cannot listen (T20d3, deliverable 10; a judgment).
const LINK_AGAIN: Duration = Duration::from_secs(5);
/// For the store's calls and the other blocking ones (T20, OP-30).
const BLOCKING: usize = 128;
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
    /// What the clients are served with.
    #[cfg(feature = "test-install")]
    pub clients: Clients,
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
    // Step 6 hands the link and Directory keys and the clients' TLS on to step 8.
    match unlocked(setup, keys) {
        Ok(unlocked) => after_the_keys(setup, unlocked),
        Err(code) => code,
    }
}

/// What step 6 hands on.
struct Unlocked {
    link: Key,
    directory: SigningKey,
    #[cfg(feature = "test-install")]
    tls: Arc<rustls::ServerConfig>,
}

/// Step 6, and for a test install the checks of the key and the port for clients. A refusal is written by then.
#[cfg(feature = "test-install")]
fn unlocked(setup: &Setup, keys: File) -> Result<Unlocked, ExitCode> {
    let keys = unlock::unlock_both(
        keys,
        &setup.link,
        &setup.clients.certificate,
        &setup.directory_key,
    );
    let keys = keys.map_err(|locked| {
        locked.log();
        ExitCode::FAILURE
    })?;
    if setup.clients.below_1024() {
        return Err(Refusal::ClientPort.end());
    }
    let tls = setup.clients.tls(&keys.client);
    let tls = tls.ok_or_else(|| Refusal::ClientKey.end())?;
    Ok(Unlocked {
        link: keys.link,
        directory: keys.directory,
        tls,
    })
}

#[cfg(not(feature = "test-install"))]
fn unlocked(setup: &Setup, keys: File) -> Result<Unlocked, ExitCode> {
    let (link, directory) =
        unlock::unlock(keys, &setup.link, &setup.directory_key).map_err(|locked| {
            locked.log();
            ExitCode::FAILURE
        })?;
    Ok(Unlocked { link, directory })
}

/// From step 7 on.
fn after_the_keys(setup: &Setup, unlocked: Unlocked) -> ExitCode {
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
    let mut builder = Builder::new_current_thread();
    let Ok(runtime) = builder.enable_all().max_blocking_threads(BLOCKING).build() else {
        return Refusal::Runtime.end();
    };
    serve(&runtime, limit, setup, unlocked);
    // Dropped in the usual way it would wait for a blocking call that may never return.
    runtime.shutdown_background();
    ExitCode::FAILURE
}

/// Steps 7d to 9, and the life of the process. It returns when the process has to end.
fn serve(runtime: &Runtime, limit: u64, setup: &Setup, unlocked: Unlocked) {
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
        // Step 8: only here, after every account is migrated and a restore is closed, is anybody listened to. The order
        // of `Opening::open` stays: migrate, close, then listen here. The link first; the clients are the last socket.
        let lines = Lines::new(setup.clock);
        let bind = {
            let link = setup.link.clone();
            let key = unlocked.link;
            let lines = Arc::clone(&lines);
            move || Socket::bind(&link, copy_of(&key), Arc::clone(&lines))
        };
        let socket = match first_bind(&bind) {
            Ok(socket) => socket,
            Err(refusal) => return refusal.log(),
        };
        // The one registry of counters, kept as long as the process. Nothing shows it yet (T20d3, OP-4).
        #[cfg(feature = "test-install")]
        let registry = Registry::default();
        #[cfg(not(feature = "test-install"))]
        let accounts = true;
        #[cfg(feature = "test-install")]
        let (accounts, live) =
            match join_clients(setup, unlocked.tls, &opened, &registry, &mut tasks) {
                Ok(accounts) => accounts,
                Err(refusal) => return refusal.log(),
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
        match socket {
            Some(_) => serving(&health, accounts),
            None => health.set(State::Degraded),
        }
        step("serving");
        let own = Directories(Arc::new(Issuing {
            system: Arc::clone(&system),
            key: unlocked.directory,
            install_id: setup.install_id,
            mark: data.join("routes-unconfirmed"),
            wall: Box::new(setup.wall),
            clock: Box::new(setup.clock),
            lines,
        }));
        tasks.spawn(link_task(
            socket,
            bind,
            Arc::clone(&health),
            accounts,
            insert,
            own,
            #[cfg(feature = "test-install")]
            live,
        ));
        // The end of the process closes the databases: nothing here waits for a call into them.
        std::mem::forget((Arc::clone(&system), databases.clone(), store));
        tasks.spawn(upkeep::idle(
            move || databases.close_idle(),
            setup.clock,
            setup.idle_every,
            setup.look,
            Arc::clone(&health),
        ));
        let sweeper = sweeper(setup, data, sweep, system);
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

/// The sweep of the blobs, and with it the removal of old copies, once after the start and once a day.
fn sweeper(setup: &Setup, data: PathBuf, sweep: SweepAccount, system: Arc<SystemDb>) -> Sweeper {
    let wall = setup.wall;
    Sweeper {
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
    }
}

/// Binds and serves the clients unless access mode or a restore mark holds them back.
#[cfg(feature = "test-install")]
fn join_clients(
    setup: &Setup,
    tls: Arc<rustls::ServerConfig>,
    opened: &Opened,
    registry: &Registry,
    tasks: &mut JoinSet<()>,
) -> Result<(bool, Option<Arc<Live>>), Refusal> {
    let clients = &setup.clients;
    if clients::held(clients, opened.restored, opened.routes_unconfirmed).is_some() {
        return Ok((false, None));
    }
    let bound = clients::bind(clients.listen).ok_or(Refusal::ClientSocket)?;
    let locks = Arc::new(crate::account_locks::AccountLocks::default());
    let live = (setup.link.edge_certificates.len() == 1).then(Arc::<Live>::default);
    let edge: Arc<dyn crate::enrol::Edge> = match &live {
        Some(live) => live.clone(),
        None => Arc::new(crate::enrol::NoEdge),
    };
    let parts = clients::Parts {
        data: &opened.data,
        locks: &locks,
        edge,
        system: &opened.system,
        store: &opened.store,
        random: setup.random,
        wall: setup.wall,
        registry,
    };
    let served = clients::serve(clients, bound, tls, &parts).ok_or(Refusal::Clients)?;
    tasks.spawn(served);
    Ok((true, live))
}

/// The first try to bind the link. Without a socket the start goes on (OP-31); a certificate it refuses ends it.
fn first_bind(bind: &impl Fn() -> Result<Socket, Unbound>) -> Result<Option<Socket>, Refusal> {
    match bind() {
        Ok(socket) => Ok(Some(socket)),
        Err(Unbound::Refused) => Err(Refusal::LinkRefused),
        Err(Unbound::NoSocket) => {
            warn!("the link cannot listen: it is tried again");
            Ok(None)
        }
    }
}

/// Serves the link. One that could not listen at the start is bound again every [`LINK_AGAIN`] (OP-31).
async fn link_task(
    socket: Option<Socket>,
    bind: impl Fn() -> Result<Socket, Unbound>,
    health: Arc<Health>,
    accounts: bool,
    insert: InsertDelivery,
    own: Directories,
    #[cfg(feature = "test-install")] live: Option<Arc<Live>>,
) {
    let socket = match socket {
        Some(socket) => socket,
        None => loop {
            sleep(LINK_AGAIN).await;
            // The certificates were good a moment ago, so only the socket is left to try.
            if let Ok(socket) = bind() {
                info!("the link listens");
                serving(&health, accounts);
                break socket;
            }
        },
    };
    #[cfg(test)]
    assert!(
        socket.shares_lines(&own.0.lines),
        "the link and Directory must share Lines"
    );
    step("link");
    #[cfg(feature = "test-install")]
    let own = Track { own, live };
    edge_link::serve(socket, insert, &own).await;
}

/// The link's key once more, for each try to bind.
#[cfg(feature = "test-install")]
fn copy_of(key: &Key) -> Key {
    Arc::clone(key)
}

#[cfg(not(feature = "test-install"))]
fn copy_of(_: &Key) -> Key {
    Key
}

/// Step 9. With clients held back, by public mode or a mark of a restore, the vault is degraded.
fn serving(health: &Health, accounts: bool) {
    if accounts {
        health.set(State::Serving);
    } else {
        health.set(State::Degraded);
    }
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
    /// The mark `restored` is there: no client is answered (T20d3, OP-2).
    #[cfg_attr(
        not(any(test, feature = "test-install")),
        expect(dead_code, reason = "a release serves nothing (O-31)")
    )]
    restored: bool,
    /// The mark `routes-unconfirmed` is there: the same.
    #[cfg_attr(
        not(any(test, feature = "test-install")),
        expect(dead_code, reason = "a release serves nothing (O-31)")
    )]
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
    /// The key or the certificate for clients cannot be used.
    #[cfg(feature = "test-install")]
    ClientKey,
    #[cfg(feature = "test-install")]
    ClientPort,
    #[cfg(feature = "test-install")]
    ClientSocket,
    #[cfg(feature = "test-install")]
    Clients,
}

inkfold_obs::claim_carries_no_mail_data! {
    #[derive(Clone, Copy)]
    pub struct Named([u8; 16]);
}

/// One `error!` for each arm, whose message the log takes as a literal only.
macro_rules! lines {
    ($refusal:expr, $($(#[$only:meta])? $variant:pat => $line:literal $(, $key:ident = $value:expr)?;)*) => {
        match $refusal {
            $($(#[$only])? $variant => error!(concat!("refusing to start: ", $line) $(, $key = $value)?),)*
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
            #[cfg(feature = "test-install")]
            Self::ClientKey => "the key or the certificate for clients cannot be used";
            #[cfg(feature = "test-install")]
            Self::ClientPort => "the port for clients is below 1024";
            #[cfg(feature = "test-install")]
            Self::ClientSocket => "clients cannot be listened for";
            #[cfg(feature = "test-install")]
            Self::Clients => "the parts that serve clients cannot be made";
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
