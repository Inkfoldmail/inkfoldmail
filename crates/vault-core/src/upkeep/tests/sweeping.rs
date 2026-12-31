//! The sweep and the routine of the reserve over a real store (card T20d1b). The seam is the store's trait
//! `Databases` around `databases.rs`: it can answer an error, hold a lease back and stop the process.

use std::fs::{self, File};
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use inkfold_store::{
    AccountStore, AccountUuid, AuthContext, BlobId, Budget, CreateAccount, Created, Databases,
    Lease, LeaseError, MessageStore, SweepAccount, Sweeping, database_path,
};
use tokio::runtime::Builder;
use tokio::time::sleep;

use crate::databases::PoolDatabases;
use crate::health::{Health, State, Trouble};
use crate::reserve;
use crate::upkeep::{Round, Sweeper, sweeps};

const ACCOUNTS: [AccountUuid; 2] = [AccountUuid([0xa1; 16]), AccountUuid([0xb2; 16])];
const DAY: Duration = Duration::from_hours(24);
const TICK: Duration = Duration::from_millis(10);

#[derive(Default)]
pub struct Seam {
    pub fails: AtomicBool,
    /// The one account whose calls fail, while the others' go on.
    fails_for: Mutex<Option<AccountUuid>>,
    /// Holds each writer back while it is locked by the test.
    held: Mutex<()>,
    writers: AtomicUsize,
    /// The writer's number at which the process stops, to be killed.
    stop_at: AtomicUsize,
}

#[derive(Clone)]
pub struct Wrapped(PoolDatabases, Arc<Seam>);

impl Wrapped {
    fn fails(&self, a: AccountUuid) -> bool {
        self.1.fails.load(SeqCst) || *self.1.fails_for.lock().unwrap() == Some(a)
    }
}

impl Databases for Wrapped {
    fn writer(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        if self.fails(a) {
            return Err(LeaseError::Failed);
        }
        drop(self.1.held.lock().unwrap());
        if self.1.writers.fetch_add(1, SeqCst) + 1 == self.1.stop_at.load(SeqCst) {
            eprintln!("at blob");
            loop {
                std::thread::park();
            }
        }
        self.0.writer(a)
    }

    fn reader(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        if self.fails(a) {
            return Err(LeaseError::Failed);
        }
        self.0.reader(a)
    }
}

/// The clock of the pool, which a test moves to have the databases closed.
static IDLE: AtomicU64 = AtomicU64::new(0);

fn idle_clock() -> Duration {
    Duration::from_secs(IDLE.load(SeqCst))
}

/// A data directory with two accounts, each with one upload that does not expire.
pub struct Vault {
    pub data: PathBuf,
    pub databases: PoolDatabases,
    pub seam: Arc<Seam>,
    pub store: Arc<AccountStore>,
}

impl Vault {
    pub fn below(parent: &Path) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let name = format!("t20s{}-{}", std::process::id(), NEXT.fetch_add(1, SeqCst));
        let data = parent.join(name);
        fs::create_dir(&data).unwrap();
        let data = fs::canonicalize(data).unwrap();
        let vault = Self::open(data);
        let create = CreateAccount::made_by_vault_core(Arc::clone(&vault.store));
        for a in ACCOUNTS {
            fs::create_dir_all(database_path(&vault.data, a).parent().unwrap()).unwrap();
            assert_eq!(create.create(a, 1_000_000), Created::Made);
            let handle = vault.store.account(a, &AuthContext::made_by_vault_core(a));
            let added = handle.unwrap().add_upload(
                BlobId([a.0[0]; 16]),
                &mut &b"body"[..],
                &mut Budget::new(4),
                i64::MAX,
            );
            assert_eq!(added, Ok(4));
        }
        vault
    }

    fn new() -> Self {
        Self::below(&std::env::temp_dir())
    }

    fn open(data: PathBuf) -> Self {
        let databases = PoolDatabases::open(8192, &data, idle_clock).unwrap();
        let seam = Arc::new(Seam::default());
        let wrapped = Wrapped(databases.clone(), Arc::clone(&seam));
        let store = AccountStore::new(&data, wrapped).unwrap();
        Self {
            data,
            databases,
            seam,
            store,
        }
    }

    /// So that the next call opens its file anew.
    pub fn close(&self) {
        IDLE.fetch_add(3600, SeqCst);
        self.databases.close_idle();
    }

    fn blobs(&self, a: AccountUuid) -> PathBuf {
        database_path(&self.data, a).with_file_name("blobs")
    }

    /// A file that no row names, of this age: a blob, or a temporary one.
    pub fn leftover(&self, a: AccountUuid, number: u8, temporary: bool, age: Duration) -> PathBuf {
        let name = format!("{number:02x}").repeat(16);
        let directory = if temporary {
            self.blobs(a).join("tmp")
        } else {
            self.blobs(a).join(&name[..2]).join(&name[2..4])
        };
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join(name);
        fs::write(&path, "left").unwrap();
        let file = File::options().write(true).open(&path).unwrap();
        file.set_modified(SystemTime::now() - age).unwrap();
        path
    }

    /// Whether each body with a row is there.
    pub fn bodies(&self) -> bool {
        ACCOUNTS.iter().all(|a| {
            let name = format!("{:02x}", a.0[0]).repeat(16);
            let path = self.blobs(*a).join(&name[..2]).join(&name[2..4]).join(name);
            path.is_file()
        })
    }

    pub fn sweeper(&self, clock: fn() -> Duration) -> Sweeper {
        Sweeper {
            data: self.data.clone(),
            sweep: SweepAccount::made_by_vault_core(Arc::clone(&self.store)),
            accounts: Box::new(|| Some(ACCOUNTS.to_vec())),
            wall: SystemTime::now,
            clock,
            free: reserve::free,
            random: filler,
            routine_at: None,
            progress: Arc::default(),
        }
    }
}

impl Drop for Vault {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.data).ok();
    }
}

fn filler(buffer: &mut [u8]) -> bool {
    buffer.fill(7);
    true
}

fn zero() -> Duration {
    Duration::ZERO
}

const TWO_HOURS: Duration = Duration::from_hours(2);
const A_MINUTE: Duration = Duration::from_mins(1);

#[test]
fn a_round_takes_the_old_leftovers_and_keeps_the_rest() {
    let vault = Vault::new();
    let old = ACCOUNTS.map(|a| vault.leftover(a, 0x11, false, TWO_HOURS));
    let temporary = vault.leftover(ACCOUNTS[1], 0x22, true, TWO_HOURS);
    let young = vault.leftover(ACCOUNTS[0], 0x33, false, A_MINUTE);
    assert!(vault.sweeper(zero).run());
    assert!(!old[0].exists() && !old[1].exists() && !temporary.exists());
    assert!(young.exists() && vault.bodies());
    let written = fs::metadata(vault.data.join("reserve")).unwrap().len();
    assert_eq!(written, reserve::LEN);
}

/// "The wall clock, read anew for each account."
#[test]
fn the_wall_clock_is_read_for_each_account() {
    static READ: AtomicUsize = AtomicUsize::new(0);
    fn wall() -> SystemTime {
        READ.fetch_add(1, SeqCst);
        SystemTime::now()
    }
    let vault = Vault::new();
    let mut sweeper = vault.sweeper(zero);
    sweeper.wall = wall;
    sweeper.run();
    assert_eq!(READ.load(SeqCst), 2);
}

fn inode(vault: &Vault) -> u64 {
    fs::metadata(vault.data.join("reserve")).unwrap().ino()
}

/// A sweeper that counts how often it lists the accounts: once for a round.
fn counted(vault: &Vault, clock: fn() -> Duration) -> (Sweeper, Arc<AtomicUsize>) {
    let rounds = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&rounds);
    let mut sweeper = vault.sweeper(clock);
    sweeper.accounts = Box::new(move || {
        count.fetch_add(1, SeqCst);
        Some(ACCOUNTS.to_vec())
    });
    (sweeper, rounds)
}

#[test]
fn a_failed_sweep_with_room_left_keeps_the_reserve() {
    let vault = Vault::new();
    let (mut sweeper, rounds) = counted(&vault, zero);
    sweeper.free = |_| Some(reserve::LEN);
    assert!(sweeper.run());
    let before = inode(&vault);
    vault.seam.fails.store(true, SeqCst);
    assert!(sweeper.run());
    assert_eq!((inode(&vault), rounds.load(SeqCst)), (before, 2));
}

#[test]
fn a_short_disk_without_a_failed_sweep_keeps_the_reserve() {
    let vault = Vault::new();
    let (mut sweeper, rounds) = counted(&vault, zero);
    sweeper.free = |_| Some(0);
    assert!(sweeper.run());
    let before = inode(&vault);
    assert!(sweeper.run());
    assert_eq!((inode(&vault), rounds.load(SeqCst)), (before, 2));
}

/// With 1.2 MB free: a second round without the reserve, then it is back; and no other such round for an hour.
#[test]
fn the_routine_runs_once_in_an_hour() {
    static NOW: AtomicU64 = AtomicU64::new(0);
    fn clock() -> Duration {
        Duration::from_secs(NOW.load(SeqCst))
    }
    let vault = Vault::new();
    let (mut sweeper, rounds) = counted(&vault, clock);
    sweeper.free = |_| Some(1_200_000);
    sweeper.random = |buffer| {
        buffer.fill(1);
        true
    };
    assert!(sweeper.run());
    vault.seam.fails.store(true, SeqCst);
    let mut ran = |at: u64| {
        NOW.store(at, SeqCst);
        sweeper.random = |buffer| {
            buffer.fill(2);
            true
        };
        fs::write(vault.data.join("reserve"), vec![1; 16 * 1024 * 1024]).unwrap();
        let before = rounds.load(SeqCst);
        assert!(sweeper.run());
        let renewed = fs::read(vault.data.join("reserve")).unwrap()[0] == 2;
        (rounds.load(SeqCst) - before, renewed)
    };
    assert_eq!(ran(100), (2, true));
    assert_eq!(ran(100 + 3599), (1, false));
    assert_eq!(ran(100 + 3600), (2, true));
}

#[test]
fn a_name_that_turns_up_later_and_is_no_plain_file_stays() {
    let vault = Vault::new();
    let target = vault.data.join("target");
    fs::write(&target, "kept").unwrap();
    symlink(&target, vault.data.join("reserve")).unwrap();
    vault.seam.fails.store(true, SeqCst);
    let (mut sweeper, rounds) = counted(&vault, zero);
    sweeper.free = |_| Some(0);
    assert!(!sweeper.run());
    assert_eq!(rounds.load(SeqCst), 1);
    assert!(
        fs::symlink_metadata(vault.data.join("reserve"))
            .unwrap()
            .is_symlink()
    );
    assert_eq!(fs::read(&target).unwrap(), b"kept");
}

/// SCR-061 and T16c5: every result, and what is counted.
#[test]
fn a_damaged_account_is_swept_and_counted() {
    let mut round = Round::default();
    for result in [
        Sweeping::Done {
            deleted: 1,
            strange: 2,
        },
        Sweeping::Damaged {
            deleted: 10,
            strange: 20,
            lost: 3,
            wrong_charge: true,
        },
        Sweeping::NoSuchAccount,
        Sweeping::Busy,
        Sweeping::NotMigrated,
        Sweeping::Failed,
    ] {
        round.count(result);
    }
    let Round {
        done,
        deleted,
        strange,
        damaged,
        lost,
        wrong_charge,
        busy,
        not_migrated,
        failed,
    } = round;
    assert_eq!((done, deleted, strange), (2, 11, 22));
    assert_eq!((damaged, lost, wrong_charge), (1, 3, 1));
    assert_eq!((busy, not_migrated, failed), (1, 1, 1));
}

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    let limit = Instant::now() + Duration::from_secs(20);
    while !done() {
        assert!(Instant::now() < limit, "no end of waiting for {what}");
        sleep(TICK).await;
    }
}

fn runtime() -> tokio::runtime::Runtime {
    Builder::new_current_thread().enable_all().build().unwrap()
}

/// The first sweep comes at once, the second a day later by the clock that is given.
#[test]
fn the_sweep_comes_at_once_and_again_after_a_day() {
    static NOW: AtomicU64 = AtomicU64::new(0);
    static READ: AtomicUsize = AtomicUsize::new(0);
    fn clock() -> Duration {
        READ.fetch_add(1, SeqCst);
        Duration::from_secs(NOW.load(SeqCst))
    }
    let vault = Vault::new();
    let first = vault.leftover(ACCOUNTS[0], 0x11, false, TWO_HOURS);
    let sweeper = vault.sweeper(clock);
    let health = Arc::new(Health::new());
    runtime().block_on(async {
        tokio::spawn(sweeps(sweeper, DAY, Duration::from_secs(20), health));
        // Only the wait reads the clock while no sweep fails: at its second look it has taken its start.
        until("the wait", || READ.load(SeqCst) >= 2).await;
        assert!(!first.exists() && vault.data.join("reserve").exists());
        let second = vault.leftover(ACCOUNTS[0], 0x12, false, TWO_HOURS);
        NOW.store(DAY.as_secs() - 1, SeqCst);
        sleep(Duration::from_millis(1500)).await;
        assert!(second.exists());
        NOW.store(DAY.as_secs(), SeqCst);
        until("the second sweep", || !second.exists()).await;
    });
}

#[test]
fn a_sweep_that_does_not_return_is_degraded_until_it_does() {
    let vault = Vault::new();
    let sweeper = vault.sweeper(zero);
    let health = Arc::new(Health::new());
    health.set(State::Serving);
    let seen = Arc::clone(&health);
    let seam = Arc::clone(&vault.seam);
    let held = seam.held.lock().unwrap();
    runtime().block_on(async {
        tokio::spawn(sweeps(sweeper, DAY, TICK, health));
        until("degraded", || seen.state() == State::Degraded).await;
        drop(held);
        until("serving again", || seen.state() == State::Serving).await;
    });
}

#[test]
fn a_reserve_that_cannot_be_written_is_degraded() {
    let vault = Vault::new();
    let mut sweeper = vault.sweeper(zero);
    sweeper.random = |_| false;
    let health = Arc::new(Health::new());
    health.set(State::Serving);
    let seen = Arc::clone(&health);
    runtime().block_on(async {
        tokio::spawn(sweeps(sweeper, DAY, Duration::from_secs(20), health));
        until("degraded", || seen.state() == State::Degraded).await;
    });
}

#[test]
fn an_account_that_fails_does_not_stop_the_others() {
    let vault = Vault::new();
    let second = vault.leftover(ACCOUNTS[1], 0x11, false, TWO_HOURS);
    *vault.seam.fails_for.lock().unwrap() = Some(ACCOUNTS[0]);
    vault.sweeper(zero).run();
    assert!(!second.exists());
}

#[test]
fn degraded_for_the_reserve_ends_when_it_is_written_again() {
    static NOW: AtomicU64 = AtomicU64::new(0);
    static WRITES: AtomicBool = AtomicBool::new(false);
    fn clock() -> Duration {
        Duration::from_secs(NOW.load(SeqCst))
    }
    let vault = Vault::new();
    let mut sweeper = vault.sweeper(clock);
    sweeper.random = |buffer| {
        buffer.fill(7);
        WRITES.load(SeqCst)
    };
    let health = Arc::new(Health::new());
    health.set(State::Serving);
    let seen = Arc::clone(&health);
    runtime().block_on(async {
        tokio::spawn(sweeps(sweeper, DAY, Duration::from_secs(20), health));
        until("degraded", || seen.state() == State::Degraded).await;
        WRITES.store(true, SeqCst);
        until("serving again", || {
            NOW.fetch_add(DAY.as_secs(), SeqCst);
            seen.state() == State::Serving
        })
        .await;
    });
}

/// The idle call returns every minute, and that must not clear a missing reserve.
#[test]
fn a_reason_that_ends_leaves_the_others() {
    let health = Health::new();
    health.set(State::Serving);
    health.trouble(Trouble::Reserve, true);
    health.trouble(Trouble::Idle, true);
    health.trouble(Trouble::Idle, false);
    assert_eq!(health.state(), State::Degraded);
    health.trouble(Trouble::Reserve, false);
    assert_eq!(health.state(), State::Serving);
}

/// Set for the process that the test below reads.
const LINES: &str = "T20D_LINES";

/// Not a test of its own: rounds that write each line of the sweep and of the reserve but the one of the start.
#[test]
fn the_rounds_whose_lines_a_test_reads() {
    let Some(data) = std::env::var_os(LINES) else {
        return;
    };
    inkfold_obs::log_to_stderr("vault-core").unwrap();
    let vault = Vault::below(Path::new(&data));
    let mut sweeper = vault.sweeper(zero);
    sweeper.free = |_| Some(0);
    assert!(sweeper.run());
    vault.seam.fails.store(true, SeqCst);
    assert!(sweeper.run());
    fs::remove_file(vault.data.join("reserve")).unwrap();
    sweeper.accounts = Box::new(|| None);
    sweeper.random = |_| false;
    assert!(!sweeper.run());
    assert!(inkfold_obs::log_written_within(Duration::from_secs(10)));
}

/// INV-7: each line whole but for its time, so that none holds anything but its words and its counts.
#[test]
fn each_line_of_the_sweep_and_the_reserve_holds_its_words_and_counts_only() {
    let vault = Vault::new();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "upkeep::tests::sweeping::the_rounds_whose_lines_a_test_reads",
            "--exact",
            "--nocapture",
        ])
        .env(LINES, &vault.data)
        .output()
        .unwrap();
    let log = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "{log}");
    let lines: Vec<_> = log
        .lines()
        .map(|line| line.split_once(' ').unwrap().1)
        .collect();
    let line = |level: &str, rest: &str| {
        format!("level=\"{level}\" program=\"vault-core\" message={rest}")
    };
    let ended = |done: u8| {
        let counts = format!("done=\"{done}\" deleted=\"0\" strange=\"0\" busy=\"0\"");
        line(
            "INFO",
            &format!("\"a sweep of all accounts has ended\" {counts}"),
        )
    };
    let not_swept = line(
        "WARN",
        "\"accounts were not swept or are damaged\" damaged=\"0\" lost=\"0\" wrong_charge=\"0\" \
         not_migrated=\"0\" failed=\"2\"",
    );
    let expected = [
        ended(2),
        ended(0),
        not_swept.clone(),
        line(
            "WARN",
            "\"the disk is full: the reserve is given up for a sweep\"",
        ),
        ended(0),
        not_swept,
        line(
            "WARN",
            "\"the accounts cannot be listed, so none was swept\"",
        ),
        line(
            "WARN",
            "\"the reserve cannot be written, or its name is no plain file\"",
        ),
    ];
    assert_eq!(lines, expected, "{log}");
}

/// Set for the process that the test below starts and kills.
const CHILD: &str = "T20D_SWEEP";

/// Not a test of its own: a round that stops at the third time the writer is asked for, which is between two leftovers.
#[test]
fn the_round_that_a_test_kills() {
    let Some(data) = std::env::var_os(CHILD) else {
        return;
    };
    let vault = Vault::open(PathBuf::from(data));
    vault.seam.stop_at.store(3, SeqCst);
    vault.sweeper(zero).run();
}

#[test]
fn a_kill_between_two_blobs_of_a_sweep_loses_no_blob_with_a_row() {
    let vault = Vault::new();
    let left = [0x11, 0x44, 0x77].map(|n| vault.leftover(ACCOUNTS[0], n, false, TWO_HOURS));
    vault.close();
    crate::start::tests::kill_at(
        "upkeep::tests::sweeping::the_round_that_a_test_kills",
        (CHILD, &vault.data),
        "blob",
    );
    let there = left.iter().filter(|path| path.exists()).count();
    assert!(
        (1..3).contains(&there),
        "not between two blobs: {there} left"
    );
    assert!(vault.bodies());
    vault.sweeper(zero).run();
    assert!(left.iter().all(|path| !path.exists()) && vault.bodies());
}

/// A file system of its own, small enough to be filled: the job `musl` mounts it (test 6).
pub const SMALL_DISK: &str = "T20D_SMALL_DISK";

/// The small disk, and a proof that it is small: nothing here fills a disk of a machine.
pub fn small_disk() -> PathBuf {
    let disk = PathBuf::from(std::env::var_os(SMALL_DISK).expect("T20D_SMALL_DISK is not set"));
    let room = rustix::fs::statvfs(&disk).unwrap();
    assert!(
        room.f_blocks * room.f_frsize <= 64 * 1024 * 1024,
        "not a small disk"
    );
    disk
}

/// Fills the disk of `directory` with a file there, until about `leave` bytes are free.
pub fn fill_disk(directory: &Path, leave: u64) -> PathBuf {
    use std::io::Write;
    let path = directory.join("filler");
    let mut file = File::options()
        .create(true)
        .append(true)
        .open(&path)
        .unwrap();
    loop {
        let left = reserve::free(directory).unwrap().saturating_sub(leave);
        let piece = usize::try_from(left.min(65536)).unwrap();
        if piece == 0 || file.write_all(&vec![0; piece]).is_err() {
            return path;
        }
    }
}

/// Real failures of a full disk, over closed databases.
#[test]
#[ignore = "needs a small file system: the job musl"]
fn a_full_disk_uses_the_reserve_once_and_gets_it_back() {
    let disk = small_disk();
    let vault = Vault::below(&disk);
    let (mut sweeper, rounds) = counted(&vault, zero);
    assert!(sweeper.run(), "no reserve on an empty disk");
    let before = inode(&vault);
    let old = vault.leftover(ACCOUNTS[0], 0x11, false, TWO_HOURS);
    // The reserve comes back at once only if the sweep frees more than the open databases take: each holds some
    // blocks of its own until it is closed.
    fs::write(&old, vec![0; 1024 * 1024]).unwrap();
    let file = File::options().write(true).open(&old).unwrap();
    file.set_modified(SystemTime::now() - TWO_HOURS).unwrap();
    // An open file keeps its blocks after it is deleted.
    drop(file);
    vault.close();
    let filler = fill_disk(&vault.data, 0);
    assert!(sweeper.run(), "the reserve did not come back");
    assert!(!old.exists() && vault.bodies());
    assert_eq!(rounds.load(SeqCst), 3);
    assert_ne!(inode(&vault), before);
    assert_eq!(
        fs::metadata(vault.data.join("reserve")).unwrap().len(),
        reserve::LEN
    );
    // Without a reserve and without room for one.
    fs::remove_file(vault.data.join("reserve")).unwrap();
    vault.close();
    fill_disk(&vault.data, 0);
    let (mut sweeper, rounds) = counted(&vault, zero);
    assert!(!sweeper.run());
    assert_eq!(rounds.load(SeqCst), 1);
    assert!(!vault.data.join("reserve").exists() && !vault.data.join("reserve.new").exists());
    fs::remove_file(filler).unwrap();
}

/// Between 1 and 1.4 MB free (`plan/status/T16b3.md`): a threshold of 1 MB would leave the reserve beside a stuck
/// install. Whether a sweep fails with so much free is the file system's matter, so the failure is the seam's.
#[test]
#[ignore = "needs a small file system: the job musl"]
fn with_a_little_over_1_mb_free_the_reserve_goes() {
    let disk = small_disk();
    let vault = Vault::below(&disk);
    let (mut sweeper, rounds) = counted(&vault, zero);
    assert!(sweeper.run());
    vault.close();
    let filler = fill_disk(&vault.data, 1_200_000);
    let free = reserve::free(&vault.data).unwrap();
    assert!((1_000_000..1_400_000).contains(&free), "{free}");
    vault.seam.fails.store(true, SeqCst);
    assert!(sweeper.run());
    // One round, then the routine's.
    assert_eq!(rounds.load(SeqCst), 3);
    fs::remove_file(filler).unwrap();
}
