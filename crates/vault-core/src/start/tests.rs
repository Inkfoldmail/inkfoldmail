//! [`run`] in a temporary directory, steps 4 to 9 (card T20d1a, "Tests", layer 1). Each start is a process of its own:
//! the log belongs to a process, and a test kills it.

#[cfg(feature = "test-install")]
use std::any::Any;
use std::collections::BTreeMap;
use std::env;
use std::io::{self, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::Instant;

use inkfold_store::database_path;
use inkfold_tenancy::create_database;

use super::fixtures::{SEED, certificate, input, pkcs8, unhex};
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
/// The group that the socket's directory must have, if not the one that it has.
const GROUP: &str = "T20D_GROUP";
/// The two accounts of a start.
const ACCOUNTS: [u8; 2] = [0xa1, 0xb2];

pub fn step(name: &str) {
    let is = |variable| env::var(variable).is_ok_and(|step| step == name);
    if is(AT) {
        #[cfg(target_os = "linux")]
        eprintln!("at-step-threads {}", threads());
        eprintln!("at {name}");
        loop {
            thread::park();
        }
    }
    assert!(!is(PANIC), "planted at {name}");
}

#[cfg(target_os = "linux")]
fn threads() -> usize {
    fs::read_dir("/proc/self/task").unwrap().count()
}

fn link() -> Link {
    Link {
        vault: "127.0.0.1:7443".parse().unwrap(),
        vault_certificate: unhex(&certificate()),
        edge_certificates: vec![unhex(&certificate())],
    }
}

fn since_the_start() -> Duration {
    static SINCE: OnceLock<Instant> = OnceLock::new();
    SINCE.get_or_init(Instant::now).elapsed()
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
        clock: since_the_start,
        idle_every: Duration::from_millis(10),
        look: Duration::from_secs(1),
        busy_pause: Duration::from_millis(10),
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
        fs::create_dir(home.0.join("run")).unwrap();
        home.mode("run", 0o710);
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
        let mut child = Command::new("sh")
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
        stdin.write_all(keys).unwrap();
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
        socket
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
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
    let mut started = home.start(8192, &input(&[&pkcs8(SEED)]), &[]);
    assert_eq!(started.end(), Some(1));
    let log = started.log();
    let line = "message=\"refusing to start: this version has no way to unlock its keys\"";
    assert!(log.lines().last().unwrap().ends_with(line), "{log}");
    assert!(!log.contains("disposable keys"), "{log}");
    assert_eq!(home.data(), before);
    assert!(!home.path("run/socket").exists());
}

/// What needs a key, and so the feature.
#[cfg(feature = "test-install")]
mod with_keys {
    use std::os::unix::fs::symlink;

    use super::*;

    const SERVING: &str = "{\"state\":\"serving\"}";
    const STARTING: &str = "{\"state\":\"starting\"}";

    fn keys() -> Vec<u8> {
        input(&[&pkcs8(SEED)])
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
        assert!(log.contains("vault-core runs without a sandbox"), "{log}");
    }

    /// One fault at a time: the exit code, the line, and `data` as it was.
    fn refused(
        line: &str,
        limit: u32,
        items: &[u8],
        fault: impl FnOnce(&Home) -> Vec<Box<dyn Any>>,
    ) {
        let home = Home::new();
        let held = fault(&home);
        let before = home.data();
        let mut started = home.start(limit, items, &[]);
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
        let cases: [(&str, Vec<u8>); 9] = [
            (
                "too many keys on standard input, or one that is too long",
                input(&[&long]),
            ),
            (
                "the keys on standard input are cut off",
                input(&[&key])[..20].to_vec(),
            ),
            (
                "not as many keys on standard input as the configuration needs",
                Vec::new(),
            ),
            (
                "not as many keys on standard input as the configuration needs",
                input(&[&key, &key]),
            ),
            (
                "a key on standard input is not of the kind for its place",
                input(&[b"no key"]),
            ),
            (
                "a key on standard input is not of the kind for its place",
                input(&[&ecdsa]),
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
                input(&[&other]),
            ),
        ];
        for (line, items) in cases {
            refused(line, 8192, &items, none);
        }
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
        refused("the data directory cannot be locked", 8192, &keys, |home| {
            fs::rename(home.path("data"), home.path("aside")).unwrap();
            fs::write(home.path("data"), "").unwrap();
            Vec::new()
        });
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
    fn an_older_system_db_is_refused_and_not_migrated() {
        refused(
            "a database is older than this version",
            8192,
            &keys(),
            |home| {
                home.sql(
                    "DELETE FROM migration WHERE version = (SELECT max(version) FROM migration)",
                );
                Vec::new()
            },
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
            "sandbox", "log", "unlock", "files", "lock", "marks", "health", "system", "damaged",
            "open", "serving", "idle",
        ] {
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
        }
    }

    #[test]
    fn a_task_that_ends_ends_the_process_with_code_1() {
        for name in ["health-task", "idle"] {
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
             INSERT INTO device_index VALUES (x'd4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4', \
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
