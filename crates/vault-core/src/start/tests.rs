//! [`run`] in a temporary directory, steps 4 to 9 (card T20d1a, "Tests", layer 1). Each start is a process of its own:
//! the log belongs to a process, and a test kills it.

#[cfg(feature = "test-install")]
use std::any::Any;
use std::collections::BTreeMap;
use std::env;
use std::io::{self, BufRead, BufReader, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::Instant;

use inkfold_store::{AccountUuid, Databases, Lease, LeaseError, database_path};
use inkfold_tenancy::{AccountDbPool, create_database};

use super::fixtures::{DIRECTORY_SEED, SEED, certificate, input, pkcs8, unhex};
use super::*;
#[cfg(feature = "test-install")]
use crate::health::SOCKET;
#[cfg(feature = "test-install")]
use inkfold_tenancy::open_database;
#[cfg(feature = "test-install")]
use std::io::Read;
#[cfg(feature = "test-install")]
use std::os::unix::net::UnixStream;

/// The directory of the start, set for the process that one of the tests below starts.
const CHILD: &str = "T20D_CHILD";
/// The step at which that process stops, to be killed.
const AT: &str = "T20D_AT";
/// The step at which it panics.
const PANIC: &str = "T20D_PANIC";
/// Set to have a line each time the databases are opened.
const COUNT: &str = "T20D_COUNT";
/// Set by the one case whose fault takes a folder of the view away: its child is not confined. Every other child is.
#[cfg(any(target_os = "linux", feature = "test-install"))]
const UNCONFINED: &str = "T20D_UNCONFINED";
/// The group that the socket's directory must have, if not the one that it has.
const GROUP: &str = "T20D_GROUP";
/// The two accounts of a start.
const ACCOUNTS: [u8; 2] = [0xa1, 0xb2];

/// Where the test's source of connections stops, set for the started process.
const HOLD: &str = "T20D_HOLD";

/// The real pool, with a stop in it that a test can ask for (seam S-b).
pub fn seam(databases: PoolDatabases, data: &Path) -> impl Databases + 'static {
    let hold = env::var(HOLD).ok();
    // A lease of `PoolDatabases` cannot be wrapped, so to hear one given back the seam has a pool of its own.
    let heard = (hold.as_deref() == Some("commit")).then(|| {
        let data = data.to_path_buf();
        let path = move |a: &AccountUuid| database_path(&data, *a);
        AccountDbPool::new(8192, path, || Duration::ZERO).unwrap()
    });
    Seam {
        databases,
        data: data.to_path_buf(),
        hold,
        heard,
    }
}

struct Seam {
    databases: PoolDatabases,
    data: PathBuf,
    hold: Option<String>,
    heard: Option<AccountDbPool<AccountUuid>>,
}

/// The files below every account's directory `of`: `tmp`, where a body lies until it has its name, or `blobs`.
pub fn files_of(data: &Path, of: &str) -> Vec<PathBuf> {
    let mut left = vec![data.join("accounts")];
    let mut files = Vec::new();
    while let Some(directory) = left.pop() {
        // Only below `data`: the path to `data` may itself have a directory of this name.
        let below = directory.strip_prefix(data).unwrap_or(&directory);
        let inside = below.components().any(|part| part.as_os_str() == of);
        for entry in fs::read_dir(&directory).into_iter().flatten().flatten() {
            if entry.path().is_dir() {
                left.push(entry.path());
            } else if inside {
                files.push(entry.path());
            }
        }
    }
    files
}

/// The blobs that have their names. `blobs/tmp` holds the bodies that have none yet.
pub fn named_blobs(data: &Path) -> Vec<PathBuf> {
    let mut files = files_of(data, "blobs");
    files.retain(|file| {
        let below = file.strip_prefix(data).unwrap_or(file);
        !below.components().any(|part| part.as_os_str() == "tmp")
    });
    files
}

impl Databases for Seam {
    fn writer(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        let named = || !named_blobs(&self.data).is_empty();
        // After the rename and before the transaction.
        if self.hold.as_deref() == Some("row") && named() {
            eprintln!("at row");
            loop {
                thread::park();
            }
        }
        let Some(pool) = &self.heard else {
            return self.databases.writer(a);
        };
        let lease = pool.writer(&a, Duration::from_secs(5));
        let lease = lease.map_err(|_| LeaseError::Failed)?;
        let commit = named();
        Ok(Lease::new(Heard { lease, commit }))
    }

    fn reader(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        self.databases.reader(a)
    }
}

/// A lease that says when it is given back, which for the writer of a row is after the commit.
struct Heard<L> {
    lease: L,
    commit: bool,
}

impl<L: std::ops::Deref> std::ops::Deref for Heard<L> {
    type Target = L::Target;

    fn deref(&self) -> &Self::Target {
        &self.lease
    }
}

impl<L> Drop for Heard<L> {
    fn drop(&mut self) {
        if self.commit {
            crate::edge_link::seam::hold_writes();
            eprintln!("at commit");
        }
    }
}

pub fn step(name: &str) {
    // So that a test can count how often the databases are opened.
    // The first step of an opening, which may end it.
    if name == "upgrade" && env::var_os(COUNT).is_some() {
        eprintln!("opening");
    }
    let is = |variable| env::var(variable).is_ok_and(|step| step == name);
    #[cfg(feature = "test-install")]
    if is(BUSY) {
        hold_system_db();
    }
    #[cfg(feature = "test-install")]
    if is(SWAP) {
        let held = PathBuf::from(env::var_os(CHILD).unwrap()).join("data/closing/held");
        eprintln!("at swap");
        while !held.is_dir() {
            thread::sleep(Duration::from_millis(10));
        }
    }
    if is(AT) {
        // Only here: from step 4 on the child is confined, and cannot read the folder that lists its threads.
        #[cfg(target_os = "linux")]
        if name == "sandbox" {
            eprintln!("at-step-threads {}", threads());
        }
        eprintln!("at {name}");
        loop {
            thread::park();
        }
    }
    assert!(!is(PANIC), "planted at {name}");
    // Step 4, where `main` confines the program: the child of a test is confined as it is, so that every test of the
    // start runs in the sandbox (card T28e1).
    #[cfg(target_os = "linux")]
    if name == "sandbox"
        && env::var_os(UNCONFINED).is_none()
        && let Some(dir) = env::var_os(CHILD).map(PathBuf::from)
    {
        let (data, health) = (dir.join("data"), dir.join("run"));
        #[cfg(feature = "test-install")]
        let (auth, client_port) = {
            let clients = clients(&dir);
            let auth = clients.auth_socket.parent().unwrap().to_path_buf();
            (auth, clients.port())
        };
        #[cfg(not(feature = "test-install"))]
        let (auth, client_port) = (dir.join("auth-core"), None);
        for folder in [
            &data,
            &data.join("accounts"),
            &data.join("snapshots"),
            &health,
        ] {
            assert!(
                folder.is_dir(),
                "the sandbox of this child needs the folder {}, which is not there",
                folder.display()
            );
        }
        crate::sandbox_tests::confine(&crate::sandbox::View {
            data: &data,
            health: &health,
            link_port: link().vault.port(),
            auth: &auth,
            client_port,
        });
        // Nothing of `/proc` is in the view.
        assert!(
            fs::read_dir("/proc/self").is_err(),
            "the child of this test is not confined"
        );
    }
}

#[cfg(target_os = "linux")]
fn threads() -> usize {
    fs::read_dir("/proc/self/task").unwrap().count()
}

/// The port of the listener for clients, set for the process that a test starts; any free one without it.
#[cfg(feature = "test-install")]
const CLIENT_PORT: &str = "T20D_CLIENT_PORT";
/// Set to have the configuration say public mode.
#[cfg(feature = "test-install")]
const PUBLIC_MODE: &str = "T20D_PUBLIC_MODE";
/// Set to have a certificate for clients that is not that of the key.
#[cfg(feature = "test-install")]
const OTHER_CERTIFICATE: &str = "T20D_OTHER_CERTIFICATE";

#[cfg(feature = "test-install")]
fn clients(dir: &Path) -> crate::clients::Clients {
    use crate::http::tls::tests::{CLIENT_KEY, VALID, certificate};
    let port = env::var(CLIENT_PORT).map_or(0, |port| port.parse().unwrap());
    // A certificate of the link's key is not that of the key for clients.
    let of = if env::var_os(OTHER_CERTIFICATE).is_some() {
        certificate(&pkcs8(SEED), VALID)
    } else {
        certificate(CLIENT_KEY, VALID)
    };
    crate::clients::Clients {
        certificate: of,
        ..clients_of(dir, port)
    }
}

/// The values of [`clients`] but for the certificate.
#[cfg(feature = "test-install")]
fn clients_of(dir: &Path, port: u16) -> crate::clients::Clients {
    crate::clients::Clients {
        listen: ([127, 0, 0, 1], port).into(),
        api_name: "vault.example.org".to_owned(),
        web: false,
        access: if env::var_os(PUBLIC_MODE).is_some() {
            inkfold_config::Access::Public
        } else {
            inkfold_config::Access::Tailnet
        },
        certificate: Vec::new(),
        auth_socket: dir.join("auth-core/socket"),
        auth_uid: rustix::process::getuid().as_raw(),
    }
}

/// The port of the link, set for the process that a test starts; any free one without it.
const PORT: &str = "T20D_PORT";
/// Between two sweeps, in milliseconds, instead of a day.
const SWEEP_MS: &str = "T20D_SWEEP_MS";
/// The wall clock is two hours on while this file is there (seam S-c).
const LATER: &str = "T20D_LATER";
/// Set to have `vault.directory_key` be the public half of the link's key.
const LINK_AS_DIRECTORY: &str = "T20D_LINK_AS_DIRECTORY";
/// Set to have a second edge pinned.
#[cfg(feature = "test-install")]
const TWO_EDGES: &str = "T20D_TWO_EDGES";
/// Set to have a source of bytes that has none.
const NO_RANDOM: &str = "T20D_NO_RANDOM";

/// The certificates of the edges, spoiled in one way.
#[cfg(feature = "test-install")]
const CERTS: &str = "T20D_CERTS";

fn link() -> Link {
    let port = env::var(PORT).map_or(0, |port| port.parse().unwrap());
    // The vault refuses a pin of an edge that is its own.
    #[cfg(feature = "test-install")]
    let edge = with_keys::link::edge_certificate();
    #[cfg(not(feature = "test-install"))]
    let edge = unhex(&certificate());
    let edge_certificates = vec![edge];
    #[cfg(feature = "test-install")]
    let edge_certificates = with_keys::link::and_a_second(edge_certificates);
    #[cfg(feature = "test-install")]
    let edge_certificates = spoiled(edge_certificates);
    Link {
        vault: ([127, 0, 0, 1], port).into(),
        vault_certificate: unhex(&certificate()),
        edge_certificates,
    }
}

#[cfg(feature = "test-install")]
fn spoiled(mut edges: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    match env::var(CERTS).as_deref() {
        Ok("unreadable") => edges.push(b"no certificate".to_vec()),
        Ok("own") => edges.push(unhex(&certificate())),
        Ok("none") => edges.clear(),
        _ => {}
    }
    edges
}

#[cfg(feature = "test-install")]
/// Set to a step, to have `system.db` busy from there on for longer than one try waits.
const BUSY: &str = "T20D_BUSY";

#[cfg(feature = "test-install")]
/// Set to a step, at which the program waits until the test has made the mark `closing` a folder with a folder in it.
/// The test makes it: from step 4 on the view lets no folder be made there.
const SWAP: &str = "T20D_SWAP";

#[cfg(feature = "test-install")]
/// Past four of the 5 s that `SQLite` waits, so that the fifth try of the start is the first that can get through.
fn hold_system_db() {
    let data = PathBuf::from(env::var_os(CHILD).unwrap()).join("data");
    let holder = open_database(&fs::canonicalize(data.join("system.db")).unwrap()).unwrap();
    holder.execute_batch("BEGIN IMMEDIATE").unwrap();
    thread::spawn(move || {
        thread::sleep(Duration::from_secs(22));
        drop(holder);
    });
}

fn wall() -> SystemTime {
    let later = env::var_os(LATER).is_some_and(|flag| Path::new(&flag).exists());
    SystemTime::now() + Duration::from_secs(if later { 7200 } else { 0 })
}

/// Runs one test of this program as a process of its own, waits until it says that it is at `at`, and kills it.
pub fn kill_at(test: &str, (name, value): (&str, &Path), at: &str) {
    let mut child = Command::new(env::current_exe().unwrap())
        .args([test, "--exact", "--nocapture"])
        .env(name, value)
        .env(AT, at)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
    let line = format!("at {at}");
    let reached = lines.any(|read| read.unwrap() == line);
    child.kill().ok();
    child.wait().ok();
    assert!(reached, "{test} did not come to {at}");
}

fn since_the_start() -> Duration {
    static SINCE: OnceLock<Instant> = OnceLock::new();
    SINCE.get_or_init(Instant::now).elapsed()
}

/// Set to have a clock that runs an hour in a second, so that databases are closed soon.
const FAST: &str = "T20D_FAST";

fn hours_in_seconds() -> Duration {
    since_the_start() * 3600
}

/// Set to have a source of bytes that fails after the first piece.
const HALF: &str = "T20D_HALF";

/// The real source on Linux. No other system has one (SCR-110, decision 5), so a test brings its own there.
fn source() -> Fill {
    fn half(_: &mut [u8]) -> bool {
        static PIECES: AtomicUsize = AtomicUsize::new(0);
        PIECES.fetch_add(1, SeqCst) == 0
    }
    #[cfg(target_os = "linux")]
    let real: Fill = reserve::random;
    // Each call other bytes, also after a kill: a blob is named by them.
    #[cfg(not(target_os = "linux"))]
    let real: Fill = |buffer| {
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        // Only the 16 bytes of a name have to differ. The reserve's 16 MiB are filled at once, or a sweep takes so long
        // that the upkeep's watch says it does not return.
        if buffer.len() != 16 {
            buffer.fill(7);
            return true;
        }
        let now = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
        let call = CALLS.fetch_add(1, SeqCst) as u128;
        let bytes = (now.as_nanos() << 20 | call).to_le_bytes();
        buffer.copy_from_slice(&bytes);
        true
    };
    if env::var_os(NO_RANDOM).is_some() {
        |_| false
    } else if env::var_os(HALF).is_some() {
        half
    } else {
        real
    }
}

/// Not a test of its own: the program that the others start. It does nothing without [`CHILD`].
#[test]
fn the_start_that_a_test_runs() {
    let Some(dir) = env::var_os(CHILD).map(PathBuf::from) else {
        return;
    };
    // Only for the test of step 4: in every other one the first line of the log has to be the program's.
    #[cfg(target_os = "linux")]
    if env::var(AT).is_ok_and(|step| step == "sandbox") {
        eprintln!("threads-before {}", threads());
    }
    let health = dir.join("run");
    let other = env::var(GROUP).ok().map(|group| group.parse().unwrap());
    let operator_group = other.unwrap_or_else(|| fs::metadata(&health).unwrap().gid());
    let setup = Setup {
        data: dir.join("data"),
        health,
        operator_group,
        link: link(),
        #[cfg(feature = "test-install")]
        clients: clients(&dir),
        install_id: [0x17; 16],
        directory_key: inkfold_signed::ed25519::SigningKey::from_seed(
            if env::var_os(LINK_AS_DIRECTORY).is_some() {
                SEED
            } else {
                DIRECTORY_SEED
            },
        )
        .public_half(),
        clock: if env::var_os(FAST).is_some() {
            hours_in_seconds
        } else {
            since_the_start
        },
        idle_every: Duration::from_millis(10),
        // Longer than `until` waits: a slow disk is no line in the log, and a call that hangs ends the test there.
        look: Duration::from_secs(60),
        busy_pause: Duration::from_millis(10),
        wall,
        sweep_every: env::var(SWEEP_MS).map_or(Duration::from_hours(24), |ms| {
            Duration::from_millis(ms.parse().unwrap())
        }),
        random: source(),
    };
    let keys = File::from(io::stdin().as_fd().try_clone_to_owned().unwrap());
    let code = run(&setup, keys);
    let _in_time = inkfold_obs::log_written_within(Duration::from_secs(5));
    assert_eq!(code, ExitCode::FAILURE);
    std::process::exit(1);
}

/// A vault in a temporary directory: `data` with a system database and two accounts, and `run` for the socket.
struct Home(PathBuf);

impl Home {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let name = format!("t20d-{}-{}", std::process::id(), NEXT.fetch_add(1, SeqCst));
        let home = Self(env::temp_dir().join(name));
        fs::create_dir_all(home.0.join("data/accounts")).unwrap();
        // The deployment makes it, and the sandbox has a rule on it.
        fs::create_dir(home.0.join("data/snapshots")).unwrap();
        fs::create_dir(home.0.join("run")).unwrap();
        home.mode("run", 0o710);
        // The deployment makes it, and the sandbox has a rule on it.
        fs::create_dir(home.0.join("auth-core")).unwrap();
        // The store and the pool need the path without links.
        let data = fs::canonicalize(home.0.join("data")).unwrap();
        drop(SystemDb::create(&data.join("system.db"), 1_800_000_000).unwrap());
        for account in ACCOUNTS {
            let path = database_path(&data, inkfold_store::AccountUuid([account; 16]));
            fs::create_dir(path.parent().unwrap()).unwrap();
            let database = create_database(&path).unwrap();
            database.execute_batch("CREATE TABLE t(x)").unwrap();
        }
        home
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn mode(&self, name: &str, mode: u32) {
        fs::set_permissions(self.path(name), fs::Permissions::from_mode(mode)).unwrap();
    }

    #[cfg(feature = "test-install")]
    fn sql(&self, sql: &str) {
        let database = open_database(&fs::canonicalize(self.path("data/system.db")).unwrap());
        database.unwrap().execute_batch(sql).unwrap();
    }

    /// Starts the program with this limit on open files, and `keys` on a standard input that stays open.
    fn start(&self, limit: u32, keys: &[u8], variables: &[(&str, &str)]) -> Started {
        let (_, module) = module_path!().split_once("::").unwrap();
        let test = format!("{module}::the_start_that_a_test_runs");
        let log = self.path("log");
        let mut shell = Command::new("sh");
        // Either one in the environment of the whole run would leave every child free. A test that wants one names it.
        #[cfg(target_os = "linux")]
        shell
            .env_remove(UNCONFINED)
            .env_remove(crate::sandbox_tests::TRACE);
        let mut child = shell
            .args(["-c", &format!("ulimit -n {limit} && exec \"$0\" \"$@\"")])
            .arg(env::current_exe().unwrap())
            .args([&test, "--exact", "--nocapture"])
            .env(CHILD, &self.0)
            .envs(variables.iter().copied())
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(File::create(&log).unwrap())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        // A build without the feature refuses without reading, so it can be gone before the keys are written.
        if let Err(error) = stdin.write_all(keys) {
            let gone = error.kind() == io::ErrorKind::BrokenPipe;
            assert!(gone && cfg!(not(feature = "test-install")), "{error}");
        }
        Started {
            child,
            stdin: Some(stdin),
            log,
        }
    }

    /// The names and bytes of everything below `data`, but the files that `SQLite` makes beside a database.
    fn data(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        let mut found = BTreeMap::new();
        let mut left = vec![self.path("data")];
        while let Some(directory) = left.pop() {
            let Ok(entries) = fs::read_dir(&directory) else {
                continue;
            };
            for entry in entries {
                let path = entry.unwrap().path();
                let name = path.to_string_lossy().into_owned();
                if fs::symlink_metadata(&path).unwrap().is_dir() {
                    left.push(path);
                } else if !name.ends_with("-wal") && !name.ends_with("-shm") {
                    let bytes = fs::read(&path).unwrap_or_default();
                    found.insert(path, bytes);
                }
            }
        }
        found
    }

    /// What health answers, or nothing while there is no socket that answers.
    #[cfg(feature = "test-install")]
    fn health(&self, request: &str) -> Option<String> {
        let mut socket = UnixStream::connect(self.path("run").join(SOCKET)).ok()?;
        // It can fail on a connection that the other side has closed: there is no answer then.
        socket
            .set_read_timeout(Some(Duration::from_secs(20)))
            .ok()?;
        write!(socket, "{request} HTTP/1.1\r\nHost: vault\r\n\r\n").ok()?;
        let mut answer = String::new();
        socket.read_to_string(&mut answer).ok()?;
        Some(answer).filter(|answer| !answer.is_empty())
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).ok();
    }
}

struct Started {
    child: Child,
    /// Open until it is taken away.
    #[cfg_attr(
        not(feature = "test-install"),
        expect(dead_code, reason = "only held open")
    )]
    stdin: Option<ChildStdin>,
    log: PathBuf,
}

impl Started {
    /// Without the lines of the test harness, and with nothing that names a member or a place (INV-3, INV-7).
    fn log(&self) -> String {
        let log = fs::read_to_string(&self.log).unwrap();
        for id in ACCOUNTS.into_iter().chain([0xc3, 0xd4]) {
            let name = format!("{id:02x}").repeat(4);
            assert!(!log.contains(&name), "{log}");
        }
        assert!(!log.contains("t20d-"), "{log}");
        assert!(!log.contains("planted-marker"), "{log}");
        log
    }

    fn end(&mut self) -> Option<i32> {
        until("the end", || self.child.try_wait().unwrap().is_some());
        self.child.wait().unwrap().code()
    }
}

impl Drop for Started {
    fn drop(&mut self) {
        self.child.kill().ok();
        self.child.wait().ok();
    }
}

fn until(what: &str, mut done: impl FnMut() -> bool) {
    let limit = Instant::now() + Duration::from_secs(40);
    while !done() {
        assert!(Instant::now() < limit, "no end of waiting for {what}");
        thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(not(feature = "test-install"))]
#[test]
fn a_program_without_the_feature_refuses_at_step_6_and_reads_no_key() {
    let home = Home::new();
    let before = home.data();
    // Standard input stays open: it does not wait for the end either.
    let mut started = home.start(8192, &input(&[&pkcs8(SEED), DIRECTORY_SEED]), &[]);
    assert_eq!(started.end(), Some(1));
    let log = started.log();
    let line = "message=\"refusing to start: this version has no way to unlock its keys\"";
    assert!(log.lines().last().unwrap().ends_with(line), "{log}");
    assert!(!log.contains("disposable keys"), "{log}");
    assert_eq!(home.data(), before);
    assert!(!home.path("run/socket").exists());
}

/// Each of the two marks is said as it is, and stays as it is.
#[test]
fn the_marks_of_a_restore_are_read_and_left() {
    for (restored, routes) in [(false, false), (true, false), (false, true), (true, true)] {
        let home = Home::new();
        let marks = [
            ("data/restored", restored),
            ("data/routes-unconfirmed", routes),
        ];
        for (mark, _) in marks.iter().filter(|(_, there)| *there) {
            fs::write(home.path(mark), "kept").unwrap();
        }
        let opening = Opening {
            data: home.path("data"),
            limit: 8192,
            clock: since_the_start,
            pause: Duration::from_millis(10),
            wall,
            random: source(),
            health: Arc::new(Health::new()),
        };
        let opened = opening.open().ok().unwrap();
        assert_eq!(
            (opened.restored, opened.routes_unconfirmed),
            (restored, routes)
        );
        for (mark, there) in marks {
            assert_eq!(
                fs::read(home.path(mark)).ok(),
                there.then(|| b"kept".to_vec())
            );
        }
    }
}

/// What needs a key, and so the feature.
/// What cannot be looked at is neither free nor a plain file: here a name below a plain file.
#[test]
fn a_mark_that_cannot_be_looked_at_is_not_free() {
    let home = Home::new();
    assert!(absent_or_plain(&home.path("plain")));
    fs::write(home.path("plain"), "").unwrap();
    assert!(absent_or_plain(&home.path("plain")));
    assert!(!absent_or_plain(&home.path("plain/closing")));
}

#[cfg(feature = "test-install")]
mod with_keys {
    use std::fmt::Write as _;
    use std::os::unix::fs::symlink;
    use std::os::unix::net::UnixListener;

    use inkfold_store::{AccountStore, CreateAccount, Created};

    use crate::http::tls::tests::CLIENT_KEY;

    mod clients;
    pub mod link;

    #[test]
    fn a_busy_system_db_is_tried_again_at_each_of_the_two_waits() {
        // In the upgrade, which has something to write; and in the `open` that follows it.
        // Side by side: each takes more than 20 s.
        thread::scope(|scope| {
            for (step, older) in [("upgrade", true), ("system", false)] {
                scope.spawn(move || {
                    let home = Home::new();
                    if older {
                        link::older(&home);
                    }
                    let mut started = start(&home, &[(BUSY, step)]);
                    serves(&home, &mut started);
                });
            }
        });
    }

    /// Set to have the child say the line of one of the errors.
    const SAY: &str = "T20D_SAY";

    #[test]
    fn each_error_of_step_7g_has_its_line() {
        use inkfold_tenancy::Error;
        use inkfold_tenancy::system::SystemError;

        let id = AccountId([0xe5; 16]);
        let account = "e5".repeat(16);
        let named = |line| format!("{line}\" account=\"{account}\"");
        let plain = |line| format!("{line}\"");
        let errors = [
            (
                UpgradeError::Unreadable(id),
                named("the database of an account cannot be read"),
            ),
            (
                UpgradeError::BadCopy(Some(id)),
                named("the copy of the database of an account failed its check"),
            ),
            (
                UpgradeError::BadCopy(None),
                plain("the copy of the system database failed its check"),
            ),
            (
                UpgradeError::Rename(io::ErrorKind::Other),
                plain("a set of copies cannot be renamed"),
            ),
            (
                UpgradeError::System(SystemError::Database(Error::DatabaseNewer)),
                plain("the database of an account is newer than this version"),
            ),
            (
                UpgradeError::System(SystemError::Database(Error::Sqlite { code: 5 })),
                plain("the system database is busy"),
            ),
            (
                UpgradeError::System(SystemError::Database(Error::Sqlite { code: 1 })),
                "the databases cannot be brought to this version\" code=\"1\"".to_owned(),
            ),
        ];
        let home = Home::new();
        if let Ok(say) = env::var(SAY) {
            let (number, system) = say.split_once(' ').unwrap();
            inkfold_obs::log_to_stderr(NAME).unwrap();
            upgrade_refusal(
                &errors[number.parse::<usize>().unwrap()].0,
                Path::new(system),
            )
            .log();
            // The log has a thread of its own.
            thread::sleep(Duration::from_millis(500));
            return;
        }
        // What a full disk can bring about gives up the reserve; a database that is too new does not.
        assert!(Refusal::Upgrade(None).may_be_the_disk());
        assert!(!Refusal::AccountNewer.may_be_the_disk());
        let (_, module) = module_path!().split_once("::").unwrap();
        let test = format!("{module}::each_error_of_step_7g_has_its_line");
        let system = home.path("data/system.db");
        for (number, (_, line)) in errors.iter().enumerate() {
            let child = Command::new(env::current_exe().unwrap())
                .args([&test, "--exact", "--nocapture"])
                .env(SAY, format!("{number} {}", system.display()))
                .output()
                .unwrap();
            let said = String::from_utf8_lossy(&child.stderr);
            let expected = format!("message=\"refusing to start: {line}");
            assert!(said.contains(&expected), "{expected}: {said}");
        }
    }

    /// The CTO's ruling of 2026-12-31: a failed closing is a refusal of the start under T20's rule A, to which rule B
    /// applies, so on a full disk the reserve is given up and the opening runs once more.
    #[test]
    fn a_closing_that_fails_may_be_the_disk() {
        assert!(Refusal::RestoreNotClosed.may_be_the_disk());
    }

    /// A test of the text, not of what happens: nothing runs between the bind and `serving` that could ask health, so a
    /// vault that said `serving` first behaves the same until something is put there.
    #[test]
    fn health_says_serving_only_after_the_link_is_bound() {
        let start = include_str!("../start.rs");
        let at = |text| {
            let mut found = start.match_indices(text).map(|(at, _)| at);
            let first = found.next().unwrap();
            assert_eq!(found.next(), None, "{text}");
            first
        };
        assert!(at("Socket::bind(") < at("health.set(State::Serving)"));
    }

    use super::*;
    use crate::databases::PoolDatabases;
    use crate::upkeep::tests::sweeping::{fill_disk, small_disk};

    const SERVING: &str = "{\"state\":\"serving\"}";
    const STARTING: &str = "{\"state\":\"starting\"}";

    fn keys() -> Vec<u8> {
        input(&[&pkcs8(SEED), CLIENT_KEY, DIRECTORY_SEED])
    }

    /// A start whose standard input is closed, so that step 6 goes on.
    fn start(home: &Home, variables: &[(&str, &str)]) -> Started {
        let mut started = home.start(8192, &keys(), variables);
        started.stdin = None;
        started
    }

    fn serves(home: &Home, started: &mut Started) {
        until("serving", || {
            let ended = started.child.try_wait().unwrap();
            assert!(ended.is_none(), "{}", started.log());
            home.health("GET /healthz")
                .is_some_and(|answer| answer.ends_with(SERVING))
        });
    }

    fn last_line(started: &Started) -> String {
        let log = started.log();
        log.lines().last().unwrap_or_default().to_owned()
    }

    #[test]
    fn a_start_in_a_temporary_directory_serves_health() {
        let home = Home::new();
        let mut started = start(&home, &[]);
        serves(&home, &mut started);
        let answer = home.health("GET /healthz").unwrap();
        assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
        let mode = fs::symlink_metadata(home.path("run/socket"))
            .unwrap()
            .mode();
        assert_eq!(mode & 0o7777, 0o666);
        for request in ["GET /", "GET /healthz/", "POST /healthz", "DELETE /healthz"] {
            let answer = home.health(request).unwrap();
            assert!(answer.starts_with("HTTP/1.1 404 "), "{request}: {answer}");
            assert!(answer.ends_with("\r\n\r\n"), "{request}: {answer}");
        }
        let log = started.log();
        let first = log.lines().next().unwrap();
        assert!(first.contains("disposable keys, never real mail"), "{log}");
        // The line that `log_in_force` writes: the child of the tests did run in the sandbox.
        #[cfg(target_os = "linux")]
        assert!(log.contains("message=\"landlock "), "{log}");
    }

    /// One fault at a time: the exit code, the line, and `data` as it was.
    fn refused(
        line: &str,
        limit: u32,
        items: &[u8],
        fault: impl FnOnce(&Home) -> Vec<Box<dyn Any>>,
    ) {
        refused_with(&[], line, limit, items, fault);
    }

    fn refused_with(
        variables: &[(&str, &str)],
        line: &str,
        limit: u32,
        items: &[u8],
        fault: impl FnOnce(&Home) -> Vec<Box<dyn Any>>,
    ) {
        let home = Home::new();
        let held = fault(&home);
        let before = home.data();
        let mut started = home.start(limit, items, variables);
        // Longer than 40 s is not needed: a busy database is tried 5 times with 5 s each.
        started.stdin = None;
        assert_eq!(started.end(), Some(1), "{line}: {}", started.log());
        let last = last_line(&started);
        // The log writes an apostrophe with a backslash.
        let written = line.replace('\'', "\\'");
        let expected = format!("message=\"refusing to start: {written}\"");
        assert!(last.contains(&expected), "{line}: {}", started.log());
        assert!(home.data() == before, "{line}: something was changed");
        drop(held);
    }

    fn none(_: &Home) -> Vec<Box<dyn Any>> {
        Vec::new()
    }

    fn locked(home: &Home, name: &str) -> Vec<Box<dyn Any>> {
        let directory = File::open(home.path(name)).unwrap();
        directory.try_lock().unwrap();
        vec![Box::new(directory)]
    }

    #[test]
    fn each_refusal_of_step_6_ends_with_code_1_and_its_line() {
        let key = pkcs8(SEED);
        let other = pkcs8(&[9; 32]);
        let long = vec![0; 4097];
        let empty: &[u8] = b"";
        // A good key of another kind: ECDSA on P-256, disposable and published.
        let ecdsa = unhex(concat!(
            "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b02010104207c436e39e227be9ed99cbb9dab4b15b0",
            "ca188456d9d9b515510042e99038df7ba1440342000437e766da2f6ae15595814adfe13a673d3945fd3793c96462492526acbd0a",
            "5778cd704a7f55f15c8627ca380e215fee158722533cc2b02deb40a0a9e9931f33c8",
        ));
        let seed: &[u8] = DIRECTORY_SEED;
        let cases: [(&str, Vec<u8>); 11] = [
            (
                "too many keys on standard input, or one that is too long",
                input(&[&long, CLIENT_KEY]),
            ),
            (
                "the keys on standard input are cut off",
                input(&[&key, CLIENT_KEY])[..20].to_vec(),
            ),
            (
                "not as many keys on standard input as the configuration needs",
                Vec::new(),
            ),
            (
                "not as many keys on standard input as the configuration needs",
                input(&[&key, CLIENT_KEY]),
            ),
            (
                "not as many keys on standard input as the configuration needs",
                input(&[&key, CLIENT_KEY, seed, seed]),
            ),
            (
                "a key on standard input is not of the kind for its place",
                input(&[b"no key", CLIENT_KEY, seed]),
            ),
            (
                "a key on standard input is not of the kind for its place",
                input(&[&ecdsa, CLIENT_KEY, seed]),
            ),
            // 16 items are within the budget, the 17th is not.
            (
                "not as many keys on standard input as the configuration needs",
                input(&[empty; 16]),
            ),
            (
                "too many keys on standard input, or one that is too long",
                input(&[empty; 17]),
            ),
            (
                "the key of the link is not that of the configured certificate",
                input(&[&other, CLIENT_KEY, seed]),
            ),
            (
                "the key of the Directory is not vault.directory_key of the configuration",
                input(&[&key, CLIENT_KEY, &[9; 32]]),
            ),
        ];
        for (line, items) in cases {
            refused(line, 8192, &items, none);
        }
    }

    #[test]
    fn the_link_s_key_as_the_key_of_the_directory_is_refused_with_its_line() {
        let home = Home::new();
        let keys = input(&[&pkcs8(SEED), CLIENT_KEY, SEED]);
        let mut started = home.start(8192, &keys, &[(LINK_AS_DIRECTORY, "1")]);
        // Step 6 reads its input to the end.
        started.stdin = None;
        assert_eq!(started.end(), Some(1), "{}", started.log());
        let line = "message=\"refusing to start: the key of the Directory is the key of the link\"";
        assert!(last_line(&started).ends_with(line), "{}", started.log());
    }

    #[test]
    fn each_refusal_of_step_7_ends_with_code_1_and_its_line() {
        let keys = keys();
        refused(
            "too few open files are allowed\" limit=\"4096",
            4096,
            &keys,
            none,
        );
        // The line has a field, so the text above ends in it.
        refused(
            "another process holds the data directory",
            8192,
            &keys,
            |home| locked(home, "data"),
        );
        refused(
            "another process holds the socket's directory",
            8192,
            &keys,
            |home| locked(home, "run"),
        );
        // The folders of the view go with `data`, so this child alone is not confined.
        refused_with(
            &[(UNCONFINED, "1")],
            "the data directory cannot be locked",
            8192,
            &keys,
            |home| {
                fs::rename(home.path("data"), home.path("aside")).unwrap();
                fs::write(home.path("data"), "").unwrap();
                Vec::new()
            },
        );
        for mode in [0o700, 0o750, 0o711, 0o2710] {
            refused(
                "the socket's directory is not as it must be",
                8192,
                &keys,
                |home| {
                    home.mode("run", mode);
                    Vec::new()
                },
            );
        }
        refused(
            "the socket's directory is not as it must be",
            8192,
            &keys,
            |home| {
                fs::rename(home.path("run"), home.path("real")).unwrap();
                symlink(home.path("real"), home.path("run")).unwrap();
                Vec::new()
            },
        );
        refused("a restore is not finished", 8192, &keys, |home| {
            fs::write(home.path("data/restoring"), "out x y\n").unwrap();
            Vec::new()
        });
        refused("a restore is not closed", 8192, &keys, |home| {
            symlink("nowhere", home.path("data/closing")).unwrap();
            Vec::new()
        });
    }

    #[test]
    fn a_socket_s_directory_of_another_group_is_refused() {
        let home = Home::new();
        let other = fs::metadata(home.path("run")).unwrap().gid() + 1;
        let mut started = start(&home, &[(GROUP, &other.to_string())]);
        assert_eq!(started.end(), Some(1), "{}", started.log());
        let line = "message=\"refusing to start: the socket\\'s directory is not as it must be\"";
        assert!(last_line(&started).ends_with(line), "{}", started.log());
        assert!(!home.path("run/socket").exists());
    }

    /// The locks and the marks come before the first file of a database is touched: their line, not that of the file.
    #[test]
    fn the_locks_and_the_marks_come_before_system_db() {
        let keys = keys();
        let gone = |home: &Home| fs::remove_file(home.path("data/system.db")).unwrap();
        refused(
            "another process holds the data directory",
            8192,
            &keys,
            |home| {
                gone(home);
                locked(home, "data")
            },
        );
        refused("a restore is not finished", 8192, &keys, |home| {
            gone(home);
            fs::write(home.path("data/restoring"), "out x y\n").unwrap();
            Vec::new()
        });
    }

    #[test]
    fn a_system_db_that_cannot_be_written_or_is_another_one_is_refused() {
        refused(
            "the file of the system database is another database",
            8192,
            &keys(),
            |home| {
                let path = fs::canonicalize(home.path("data"))
                    .unwrap()
                    .join("system.db");
                fs::remove_file(&path).unwrap();
                let other = create_database(&path).unwrap();
                other.execute_batch("CREATE TABLE t(x)").unwrap();
                Vec::new()
            },
        );
        // Root may write whatever the mode says.
        if rustix::process::geteuid().is_root() {
            return;
        }
        refused(
            "the system database cannot be written",
            8192,
            &keys(),
            |home| {
                home.mode("data/system.db", 0o444);
                Vec::new()
            },
        );
    }

    #[test]
    fn a_file_at_the_socket_s_name_is_refused_and_stays() {
        for make in [
            |path: &Path| fs::write(path, "kept").unwrap(),
            |path: &Path| fs::create_dir(path).unwrap(),
            |path: &Path| symlink("elsewhere", path).unwrap(),
        ] {
            let home = Home::new();
            let path = home.path("run/socket");
            make(&path);
            let before = fs::symlink_metadata(&path).unwrap().ino();
            let mut started = start(&home, &[]);
            assert_eq!(started.end(), Some(1));
            let line = "message=\"refusing to start: the health socket cannot be made\"";
            assert!(last_line(&started).ends_with(line), "{}", started.log());
            assert_eq!(fs::symlink_metadata(&path).unwrap().ino(), before);
        }
    }

    #[test]
    fn a_missing_system_db_is_not_made() {
        refused("the system database is missing", 8192, &keys(), |home| {
            fs::remove_file(home.path("data/system.db")).unwrap();
            Vec::new()
        });
    }

    #[test]
    fn a_newer_system_db_is_refused_and_unchanged() {
        refused(
            "the system database is newer than this version",
            8192,
            &keys(),
            |home| {
                home.sql(
                    "INSERT INTO migration SELECT db, max(version) + 1, 0 FROM migration WHERE db = 'system'",
                );
                Vec::new()
            },
        );
    }

    #[test]
    fn an_unreadable_account_is_refused_and_nothing_is_migrated() {
        // Refused only when the upgrade cannot be made (card T20d2): here an account has no file.
        refused(UNREADABLE, 8192, &keys(), |home| {
            older_with_an_account_without_a_file(home);
            Vec::new()
        });
    }

    /// The one account that a line of the log may name, and its line (card T32b2).
    const UNREADABLE: &str = "the database of an account cannot be read\" \
                              account=\"e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5";

    /// `system.db` of version 3, and an active account whose database is not there.
    fn older_with_an_account_without_a_file(home: &Home) {
        link::older(home);
        home.sql(
            "INSERT INTO account VALUES (x'e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5', 'planted-marker-login', 'member', \
             'active', 0, 0, NULL, 0)",
        );
    }

    #[test]
    fn health_says_starting_while_system_db_is_busy() {
        let home = Home::new();
        let path = fs::canonicalize(home.path("data/system.db")).unwrap();
        let holder = open_database(&path).unwrap();
        holder.execute_batch("BEGIN IMMEDIATE").unwrap();
        let mut started = start(&home, &[]);
        let mut answer = String::new();
        until("the socket", || {
            answer = home.health("GET /healthz").unwrap_or_default();
            !answer.is_empty()
        });
        assert!(answer.starts_with("HTTP/1.1 503 "), "{answer}");
        assert!(answer.ends_with(STARTING), "{answer}");
        holder.execute_batch("ROLLBACK").unwrap();
        serves(&home, &mut started);
    }

    #[test]
    fn a_system_db_that_stays_busy_is_a_refusal() {
        refused("the system database is busy", 8192, &keys(), |home| {
            let path = fs::canonicalize(home.path("data/system.db")).unwrap();
            let holder = open_database(&path).unwrap();
            holder.execute_batch("BEGIN IMMEDIATE").unwrap();
            vec![Box::new(holder)]
        });
    }

    #[test]
    fn a_second_start_refuses_and_touches_nothing() {
        let home = Home::new();
        let mut first = start(&home, &[]);
        serves(&home, &mut first);
        // The first start writes the reserve after it serves (T20d1b).
        until("the reserve", || reserved(&home));
        let before = home.data();
        let socket = fs::symlink_metadata(home.path("run/socket")).unwrap().ino();
        // Its log in another place, so that the first one's stays.
        let other = home.path("log-of-the-second");
        fs::rename(home.path("log"), &other).unwrap();
        let mut second = start(&home, &[]);
        assert_eq!(second.end(), Some(1));
        let line = "message=\"refusing to start: another process holds the data directory\"";
        assert!(last_line(&second).ends_with(line), "{}", second.log());
        assert_eq!(home.data(), before);
        assert_eq!(
            fs::symlink_metadata(home.path("run/socket")).unwrap().ino(),
            socket
        );
        serves(&home, &mut first);
    }

    #[test]
    fn a_kill_at_each_step_and_the_next_start_serves() {
        let home = Home::new();
        for name in [
            "sandbox",
            "log",
            "unlock",
            "files",
            "lock",
            "marks",
            "health",
            "system",
            "damaged",
            "open",
            "serving",
            "link",
            "idle",
            "sweep",
            "reserve-new",
            "reserve-piece",
            "reserve-written",
            "reserve-synced",
            "reserve-renamed",
        ] {
            // So that it is written again, and the steps of that are reached.
            fs::remove_file(home.path("data/reserve")).ok();
            let started = start(&home, &[(AT, name)]);
            let at = format!("at {name}\n");
            until(name, || started.log().contains(&at));
            // One thread runs at step 4 (SCR-074): as many as before the call of `run`.
            #[cfg(target_os = "linux")]
            if name == "sandbox" {
                let log = started.log();
                let count = |start: &str| -> usize {
                    let line = log.lines().find_map(|line| line.strip_prefix(start));
                    line.unwrap().parse().unwrap()
                };
                assert_eq!(count("at-step-threads "), count("threads-before "), "{log}");
            }
            drop(started);
            let mut again = start(&home, &[]);
            serves(&home, &mut again);
            until("the reserve", || reserved(&home));
            assert!(!home.path("data/reserve.new").exists(), "{name}");
        }
    }

    #[test]
    fn a_task_that_ends_ends_the_process_with_code_1() {
        for name in ["health-task", "link", "idle", "sweep"] {
            let home = Home::new();
            let mut started = start(&home, &[(PANIC, name)]);
            // The task of health panics when somebody asks.
            until("the end", || {
                home.health("GET /healthz");
                started.child.try_wait().unwrap().is_some()
            });
            assert_eq!(started.end(), Some(1), "{name}: {}", started.log());
            let log = started.log();
            assert!(log.contains("a task of the process ended"), "{name}: {log}");
        }
    }

    /// Markers as account id, device id and login; the directory names are those of the accounts. `log` looks for all of
    /// them in every test here.
    #[test]
    fn inv_3_and_inv_7_the_log_names_nobody() {
        let home = Home::new();
        home.sql(
            "INSERT INTO account VALUES (x'c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3', 'planted-marker-login', 'member', \
             'active', 0, 0, NULL, 0); \
             INSERT INTO device_index(device_id, account_uuid, cert_serial, revoked) VALUES (x'd4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4', \
             x'c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3', NULL, 0)",
        );
        let mut started = start(&home, &[]);
        serves(&home, &mut started);
        let answer = home.health("GET /healthz").unwrap();
        assert!(
            !answer.contains("planted") && !answer.contains("c3c3"),
            "{answer}"
        );
        drop(started);
        fs::remove_file(home.path("data/system.db")).unwrap();
        let mut refused = start(&home, &[]);
        assert_eq!(refused.end(), Some(1));
        refused.log();
    }

    /// The id of the one device that a test of the closing plants.
    const DEVICE: &str = "x'd4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4'";

    fn plant_device(home: &Home) {
        home.sql(&format!(
            "INSERT INTO account VALUES (x'c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3', 'planted-marker-login', 'member', \
             'active', 0, 0, NULL, 0); \
             INSERT INTO device_index(device_id, account_uuid, cert_serial, revoked) VALUES ({DEVICE}, x'c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3', NULL, 0)"
        ));
    }

    fn revoked(home: &Home) -> i64 {
        let database =
            open_database(&fs::canonicalize(home.path("data/system.db")).unwrap()).unwrap();
        let sql = format!("SELECT revoked FROM device_index WHERE device_id = {DEVICE}");
        database.query_row(&sql, [], |row| row.get(0)).unwrap()
    }

    const NOT_CLOSED: &str = "message=\"refusing to start: a restore is not closed\"";

    #[test]
    fn a_start_after_a_restore_revokes_every_device() {
        let home = Home::new();
        plant_device(&home);
        assert_eq!(revoked(&home), 0);
        fs::write(home.path("data/closing"), "").unwrap();
        let mut started = start(&home, &[]);
        serves(&home, &mut started);
        assert_eq!(revoked(&home), 1);
        assert!(!home.path("data/closing").exists());
    }

    /// SCR-078, test 5: the mark goes only after the closing is on disk.
    #[test]
    fn a_kill_between_the_closing_and_the_removal_and_the_next_start_serves() {
        let home = Home::new();
        plant_device(&home);
        fs::write(home.path("data/closing"), "").unwrap();
        let started = start(&home, &[(AT, "closed")]);
        until("closed", || started.log().contains("at closed\n"));
        drop(started);
        assert_eq!(revoked(&home), 1);
        assert!(home.path("data/closing").exists());
        let mut again = start(&home, &[]);
        serves(&home, &mut again);
        assert_eq!(revoked(&home), 1);
        assert!(!home.path("data/closing").exists());
    }

    #[test]
    fn nobody_is_listened_to_before_the_closing() {
        let home = Home::new();
        plant_device(&home);
        fs::write(home.path("data/closing"), "").unwrap();
        let bound = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = bound.local_addr().unwrap().port();
        drop(bound);
        let number = port.to_string();
        let started = start(&home, &[(PORT, &number), (AT, "closed")]);
        until("closed", || started.log().contains("at closed\n"));
        assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_err());
    }

    /// The step `damaged` is the one after the closing, so by then it is done and the mark is gone.
    #[test]
    fn the_closing_comes_right_after_system_db_is_opened() {
        let home = Home::new();
        plant_device(&home);
        fs::write(home.path("data/closing"), "").unwrap();
        let started = start(&home, &[(AT, "damaged")]);
        until("damaged", || started.log().contains("at damaged\n"));
        assert_eq!(revoked(&home), 1);
        assert!(!home.path("data/closing").exists());
    }

    /// The mark stops being one after step 7c (at `system`), or after the closing (at `closed`): `found`, and then
    /// `finish`, fails.
    #[test]
    fn a_mark_that_cannot_be_read_or_removed_ends_the_start() {
        for (at, closed) in [("system", 0), ("closed", 1)] {
            let home = Home::new();
            plant_device(&home);
            fs::write(home.path("data/closing"), "").unwrap();
            let mut started = start(&home, &[(SWAP, at)]);
            until(at, || started.log().contains("at swap\n"));
            let mark = home.path("data/closing");
            fs::remove_file(&mark).unwrap();
            fs::create_dir_all(mark.join("held")).unwrap();
            // The log has no line for serving, so health is asked while the process lives.
            until("the end", || {
                let health = home.health("GET /healthz").unwrap_or_default();
                assert!(!health.ends_with(SERVING), "{at}: it serves");
                started.child.try_wait().unwrap().is_some()
            });
            assert_eq!(started.end(), Some(1), "{at}: {}", started.log());
            assert!(
                last_line(&started).ends_with(NOT_CLOSED),
                "{at}: {}",
                started.log()
            );
            assert_eq!(revoked(&home), closed, "{at}");
        }
    }

    #[test]
    fn a_closing_that_fails_ends_the_start_and_keeps_the_mark() {
        let home = Home::new();
        plant_device(&home);
        home.sql(
            "CREATE TRIGGER no BEFORE UPDATE ON device_index BEGIN SELECT RAISE(ABORT, 'no'); END",
        );
        fs::write(home.path("data/closing"), "").unwrap();
        let mut started = start(&home, &[]);
        assert_eq!(started.end(), Some(1), "{}", started.log());
        assert!(
            last_line(&started).ends_with(NOT_CLOSED),
            "{}",
            started.log()
        );
        assert!(!started.log().contains("serving"));
        assert_eq!(revoked(&home), 0);
        assert!(home.path("data/closing").exists());
    }

    /// `system.db` is gone in each case, so a line from a later step would say that.
    #[test]
    fn a_mark_that_is_no_plain_file_is_refused() {
        let keys = keys();
        let refused_with = |line: &str, mark: &str, make: &dyn Fn(&Home, PathBuf)| {
            refused(line, 8192, &keys, |home| {
                fs::remove_file(home.path("data/system.db")).unwrap();
                make(home, home.path("data").join(mark));
                Vec::new()
            });
        };
        let folder = |_: &Home, mark: PathBuf| fs::create_dir(mark).unwrap();
        let link_to_a_file = |home: &Home, mark: PathBuf| {
            fs::write(home.path("data/plain"), "").unwrap();
            symlink("plain", mark).unwrap();
        };
        let dangling = |_: &Home, mark: PathBuf| symlink("nowhere", mark).unwrap();
        refused_with("a restore is not closed", "closing", &folder);
        refused_with("a restore is not closed", "closing", &link_to_a_file);
        for mark in ["restored", "routes-unconfirmed"] {
            let line = "a mark of a restore is not a plain file";
            refused_with(line, mark, &folder);
            refused_with(line, mark, &dangling);
        }
    }

    /// Step 7c comes before the health socket, so a refusal there leaves no socket.
    #[test]
    fn a_mark_is_refused_before_the_health_socket() {
        for mark in ["closing", "restored", "routes-unconfirmed"] {
            let home = Home::new();
            fs::create_dir(home.path("data").join(mark)).unwrap();
            let mut started = start(&home, &[]);
            assert_eq!(started.end(), Some(1), "{mark}: {}", started.log());
            assert!(!home.path("run").join(SOCKET).exists(), "{mark}");
        }
    }

    /// The card orders only `restoring` against `closing`. This pins the built order for the other marks.
    #[test]
    fn a_restore_that_is_not_finished_wins_over_a_mark_that_is_no_plain_file() {
        refused("a restore is not finished", 8192, &keys(), |home| {
            fs::write(home.path("data/restoring"), "").unwrap();
            fs::create_dir(home.path("data/restored")).unwrap();
            Vec::new()
        });
    }

    #[test]
    fn a_restore_that_is_not_finished_wins_over_closing() {
        let home = Home::new();
        plant_device(&home);
        fs::write(home.path("data/restoring"), "").unwrap();
        fs::write(home.path("data/closing"), "").unwrap();
        let mut started = start(&home, &[]);
        assert_eq!(started.end(), Some(1), "{}", started.log());
        let line = "message=\"refusing to start: a restore is not finished\"";
        assert!(last_line(&started).ends_with(line), "{}", started.log());
        assert_eq!(revoked(&home), 0);
        assert!(home.path("data/closing").exists());
    }

    fn reserved(home: &Home) -> bool {
        fs::metadata(home.path("data/reserve")).is_ok_and(|found| found.len() == reserve::LEN)
    }

    #[test]
    fn a_reserve_that_is_no_plain_file_is_a_refusal_and_stays() {
        for name in ["reserve", "reserve.new"] {
            for kind in 0..3 {
                refused("the reserve is not a plain file", 8192, &keys(), |home| {
                    let path = home.path("data").join(name);
                    fs::write(home.path("target"), "kept").unwrap();
                    match kind {
                        0 => symlink(home.path("target"), &path).unwrap(),
                        1 => fs::create_dir(&path).unwrap(),
                        // Bound beside and moved: the path of a socket may not be long.
                        _ => {
                            drop(UnixListener::bind(home.path("s")).unwrap());
                            fs::rename(home.path("s"), &path).unwrap();
                        }
                    }
                    let ino = fs::symlink_metadata(&path).unwrap().ino();
                    let target = home.path("target");
                    vec![Box::new(Stays(path, ino, target))]
                });
            }
        }
    }

    /// Looked at when the refusal has been checked: the name is what it was, and the target of the link too.
    struct Stays(PathBuf, u64, PathBuf);

    impl Drop for Stays {
        fn drop(&mut self) {
            assert_eq!(fs::symlink_metadata(&self.0).unwrap().ino(), self.1);
            assert_eq!(fs::read(&self.2).unwrap(), b"kept");
        }
    }

    /// A step of the opening that fails on a disk with room keeps the reserve.
    #[test]
    fn a_refusal_with_room_left_keeps_the_reserve() {
        refused(UNREADABLE, 8192, &keys(), |home| {
            fs::write(home.path("data/reserve"), "reserve").unwrap();
            older_with_an_account_without_a_file(home);
            Vec::new()
        });
    }

    /// SCR-110, test 4: the source fails half way.
    #[test]
    fn a_reserve_that_cannot_be_written_is_degraded_and_the_process_lives() {
        let home = Home::new();
        let mut started = start(&home, &[(HALF, "1")]);
        until("degraded", || {
            let health = home.health("GET /healthz").unwrap_or_default();
            health.ends_with("{\"state\":\"degraded\"}")
        });
        assert!(started.child.try_wait().unwrap().is_none());
        assert!(!home.path("data/reserve").exists());
        assert!(!home.path("data/reserve.new").exists());
    }

    /// The accounts of `home` as the store makes them, with their rows, and a leftover of this age in each.
    fn real_accounts(home: &Home, age: Duration) -> Vec<PathBuf> {
        let data = fs::canonicalize(home.path("data")).unwrap();
        let databases = PoolDatabases::open(8192, &data, since_the_start).unwrap();
        let store = AccountStore::new(&data, databases).unwrap();
        let create = CreateAccount::made_by_vault_core(store);
        let mut leftovers = Vec::new();
        for account in ACCOUNTS {
            let a = inkfold_store::AccountUuid([account; 16]);
            let database = database_path(&data, a);
            fs::remove_file(&database).unwrap();
            assert_eq!(create.create(a, 1_000_000), Created::Made);
            let hex = format!("{account:02x}").repeat(16);
            home.sql(&format!(
                "INSERT INTO account VALUES (x'{hex}', 'planted-marker-{account}', 'member', 'active', 0, 0, \
                 NULL, 0)"
            ));
            let name = "5e".repeat(16);
            let blob = database.with_file_name("blobs").join("5e/5e");
            fs::create_dir_all(&blob).unwrap();
            fs::write(blob.join(&name), "left").unwrap();
            let file = File::options().write(true).open(blob.join(&name)).unwrap();
            file.set_modified(SystemTime::now() - age).unwrap();
            leftovers.push(blob.join(name));
        }
        leftovers
    }

    /// Each line of a start whole but for its time, once the sweep has said its one: so that no line holds anything
    /// but these words and these numbers (INV-7). An id would be a field that is not here, in any form.
    fn lines_of_a_sweep(started: &Started, deleted: u32) {
        let numbers = format!("done=\"2\" deleted=\"{deleted}\" strange=\"0\" busy=\"0\"");
        until("the line", || started.log().contains(&numbers));
        let log = started.log();
        // The line of the sandbox, on Linux, has the version of the kernel. The tests of the sandbox hold it.
        let lines: Vec<_> = log
            .lines()
            .filter(|line| !line.contains("message=\"landlock "))
            .map(|line| line.split_once(' ').unwrap().1)
            .collect();
        let expected = [
            format!(
                "level=\"WARN\" program=\"vault-core\" message=\"{}\"",
                inkfold_config::TEST_MARKER.unwrap()
            ),
            r#"level="WARN" program="vault-core" message="no signed descriptor is served""#
                .to_owned(),
            format!(
                "level=\"INFO\" program=\"vault-core\" message=\"a sweep of all accounts has ended\" {numbers}"
            ),
        ];
        assert_eq!(lines, expected, "{log}");
    }

    /// Through `start::run`: the accounts come from `system.db`. A second start finds nothing to do and keeps the
    /// reserve that is there.
    #[test]
    fn the_running_vault_sweeps() {
        let home = Home::new();
        let old = real_accounts(&home, Duration::from_hours(2));
        let mut started = start(&home, &[]);
        serves(&home, &mut started);
        until("the reserve", || reserved(&home));
        assert!(old.iter().all(|path| !path.exists()));
        lines_of_a_sweep(&started, 2);
        drop(started);
        let written = fs::metadata(home.path("data/reserve")).unwrap().ino();
        let mut again = start(&home, &[]);
        serves(&home, &mut again);
        lines_of_a_sweep(&again, 0);
        assert_eq!(
            fs::metadata(home.path("data/reserve")).unwrap().ino(),
            written
        );
    }

    /// A directory on the small disk, which goes also when a test fails: the next test needs the room.
    struct OnDisk(PathBuf);

    impl Drop for OnDisk {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).ok();
        }
    }

    /// A vault whose `data` lies on the small disk; the log and the socket stay outside, where there is room.
    fn on_small_disk() -> (Home, OnDisk) {
        let home = Home::new();
        let disk = small_disk().join(home.0.file_name().unwrap());
        let status = Command::new("cp")
            .arg("-R")
            .args([&home.path("data"), &disk])
            .status()
            .unwrap();
        assert!(status.success());
        fs::remove_dir_all(home.path("data")).unwrap();
        symlink(&disk, home.path("data")).unwrap();
        (home, OnDisk(disk))
    }

    /// "A start on a full disk": the reserve goes and the start succeeds; without one it is a refusal.
    #[test]
    #[ignore = "needs a small file system: the job musl"]
    fn a_start_on_a_full_disk_gives_up_the_reserve_or_refuses() {
        let (home, on_disk) = on_small_disk();
        let disk = &on_disk.0;
        // No start before the disk is full: the files of an open database, which a kill leaves, have their room.
        assert!(reserve::keep(disk, source()));
        fill_disk(disk, 0);
        let mut started = start(&home, &[]);
        serves(&home, &mut started);
        assert_eq!(given_up(&started), [GIVEN_UP]);
        drop(started);
        // Without a reserve, and with the files of the open database gone as a clean stop takes them.
        let settle = || {
            for name in ["system.db-wal", "system.db-shm"] {
                fs::remove_file(disk.join(name)).ok();
            }
        };
        settle();
        fs::remove_file(disk.join("reserve")).ok();
        fill_disk(disk, 0);
        let mut refused = start(&home, &[]);
        assert_eq!(refused.end(), Some(1), "{}", refused.log());
        assert!(last_line(&refused).contains("refusing to start: "));
        drop(refused);
        // A failure that stays: the steps run once more, and once only.
        fs::remove_file(disk.join("filler")).unwrap();
        settle();
        home.sql("DELETE FROM migration WHERE version = (SELECT max(version) FROM migration)");
        settle();
        assert!(reserve::keep(disk, source()));
        fill_disk(disk, 0);
        let mut older = start(&home, &[(COUNT, "1")]);
        assert_eq!(older.end(), Some(1), "{}", older.log());
        let stays = "the databases cannot be brought to this version";
        assert!(last_line(&older).contains(stays), "{}", older.log());
        assert_eq!(older.log().lines().filter(|l| *l == "opening").count(), 2);
        assert_eq!(given_up(&older), [GIVEN_UP]);
        drop(older);
        // A missing database is not the disk's doing: the reserve stays.
        fs::remove_file(disk.join("filler")).unwrap();
        settle();
        fs::remove_file(disk.join("system.db")).unwrap();
        assert!(reserve::keep(disk, source()));
        fill_disk(disk, 0);
        let mut missing = start(&home, &[(COUNT, "1")]);
        assert_eq!(missing.end(), Some(1), "{}", missing.log());
        assert!(last_line(&missing).contains("the system database is missing"));
        assert_eq!(missing.log().lines().filter(|l| *l == "opening").count(), 1);
        assert_eq!(given_up(&missing), Vec::<String>::new());
        assert_eq!(
            fs::metadata(disk.join("reserve")).unwrap().len(),
            reserve::LEN
        );
    }

    /// The line of a start that gives the reserve up, whole but for its time (INV-7).
    const GIVEN_UP: &str = "level=\"WARN\" program=\"vault-core\" \
                            message=\"the disk is full: the reserve is given up to open the databases\"";

    fn given_up(started: &Started) -> Vec<String> {
        let log = started.log();
        let lines = log
            .lines()
            .filter(|line| line.contains("the disk is full: "));
        let lines = lines.filter(|line| line.contains("to open the databases"));
        lines
            .map(|line| line.split_once(' ').unwrap().1.to_owned())
            .collect()
    }

    /// Room for the databases and none for the reserve: `degraded`, and the process lives.
    #[test]
    #[ignore = "needs a small file system: the job musl"]
    fn without_room_for_the_reserve_the_vault_is_degraded_and_lives() {
        let (home, on_disk) = on_small_disk();
        let disk = &on_disk.0;
        fill_disk(disk, 4 * 1024 * 1024);
        let mut started = start(&home, &[]);
        until("degraded", || {
            let health = home.health("GET /healthz").unwrap_or_default();
            health.ends_with("{\"state\":\"degraded\"}")
        });
        thread::sleep(Duration::from_millis(500));
        assert!(started.child.try_wait().unwrap().is_none());
        assert!(!disk.join("reserve").exists() && !disk.join("reserve.new").exists());
        drop(started);
    }

    /// Test 8, measured and reported, no gate: 250 accounts, the start and the memory of the idle process. The process
    /// is this test program, which holds the tests too.
    #[test]
    #[ignore = "a measurement, run by hand"]
    fn measure_250_accounts() {
        let home = Home::new();
        let data = fs::canonicalize(home.path("data")).unwrap();
        let databases = PoolDatabases::open(8192, &data, since_the_start).unwrap();
        let store = AccountStore::new(&data, databases).unwrap();
        let create = CreateAccount::made_by_vault_core(store);
        let mut rows = String::from("BEGIN;");
        for number in 0..250_u32 {
            let mut id = [0x11; 16];
            id[..4].copy_from_slice(&number.wrapping_mul(0x9e37_79b9).to_be_bytes());
            let a = inkfold_store::AccountUuid(id);
            fs::create_dir_all(database_path(&data, a).parent().unwrap()).unwrap();
            assert_eq!(create.create(a, 1_000_000), Created::Made);
            let hex = format!("{:032x}", u128::from_be_bytes(id));
            write!(
                rows,
                "INSERT INTO account VALUES (x'{hex}', 'm{number}', 'member', 'active', 0, 0, NULL, 0);"
            )
            .unwrap();
        }
        rows.push_str("COMMIT");
        home.sql(&rows);
        drop(create);
        // Linux has no `ps` everywhere; macOS has no `/proc`.
        let memory = |started: &Started| {
            let id = started.child.id().to_string();
            if let Ok(status) = fs::read_to_string(format!("/proc/{id}/status")) {
                let line = status.lines().find_map(|line| line.strip_prefix("VmRSS:"));
                return line.unwrap().trim().trim_end_matches(" kB").to_owned();
            }
            let ps = Command::new("ps")
                .args(["-o", "rss=", "-p", &id])
                .output()
                .unwrap();
            String::from_utf8(ps.stdout).unwrap().trim().to_owned()
        };
        let began = Instant::now();
        let mut started = start(&home, &[(FAST, "1")]);
        serves(&home, &mut started);
        let serving = began.elapsed();
        until("the sweep", || reserved(&home));
        let swept = began.elapsed();
        let open = memory(&started);
        // Ten minutes of the fast clock are a sixth of a second.
        thread::sleep(Duration::from_secs(2));
        let idle = memory(&started);
        println!("serving after {serving:?}; first sweep and reserve after {swept:?}");
        println!("resident: {open} KiB after the sweep, {idle} KiB with the databases closed");

        #[cfg(target_os = "linux")]
        {
            let stat = format!("/proc/{}/stat", started.child.id());
            let sample = || {
                let stat = fs::read_to_string(&stat).unwrap();
                (Instant::now(), process_cpu_ticks(&stat))
            };
            let ticks_per_second = u32::try_from(rustix::param::clock_ticks_per_second()).unwrap();

            serves(&home, &mut started);
            let before_rss = memory(&started);
            let (window_start, first) = sample();
            // The fast clock makes the next daily sweep due after about 24 real seconds.
            thread::sleep(Duration::from_secs(15));
            let (window_end, last) = sample();
            let after_rss = memory(&started);
            serves(&home, &mut started);

            let elapsed = window_end.duration_since(window_start);
            let ticks = u32::try_from(last.checked_sub(first).unwrap()).unwrap();
            let percent =
                100.0 * f64::from(ticks) / f64::from(ticks_per_second) / elapsed.as_secs_f64();
            println!(
                "idle over {elapsed:?}: {percent:.3}% of one logical CPU ({ticks} ticks at \
                 {ticks_per_second} Hz); resident {before_rss} -> {after_rss} KiB"
            );
        }
    }

    #[cfg(target_os = "linux")]
    fn process_cpu_ticks(stat: &str) -> u64 {
        // The process name can contain spaces and closing parentheses. Field 3 starts after its last ')'.
        let (_, fields) = stat.rsplit_once(')').unwrap();
        let mut fields = fields.split_whitespace();
        let user = fields.nth(11).unwrap().parse::<u64>().unwrap();
        let system = fields.next().unwrap().parse::<u64>().unwrap();
        user + system
    }

    #[test]
    fn a_damaged_row_is_a_warning_and_not_a_refusal() {
        let home = Home::new();
        home.sql("INSERT INTO account VALUES (x'00', 'a', 'member', 'active', 0, 0, NULL, 0)");
        let mut started = start(&home, &[]);
        serves(&home, &mut started);
        let line = "message=\"rows of the system database are damaged\" ids=\"1\" intents=\"0\"";
        until("the warning", || started.log().contains(line));
    }
}
