//! The finished program on the files of a host, under its real UID (card T22d3b). Root starts these in the `musl` job of
//! CI, each in a run of its own, because they share `/etc/inkfoldmail`, `/var/lib/inkfoldmail`, `/run/inkfoldmail` and
//! `/auth`. They pass on Linux only, on a machine that is thrown away. The caller is this test program once more.
//!
//! They are here and not in `tests/`, because the caller is the client of the other tests. So `CARGO_BIN_EXE_` is not
//! there, and [`PROGRAM`] names the program: a build of the same kind as that of the tests. The signed configurations are
//! those of `edge-gate`'s tests.

use std::fs::{self, File, Permissions};
use std::io::{PipeReader, Read, Write, pipe};
use std::os::unix::fs::{PermissionsExt, chown};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};

use inkfold_config::Error as Refused;

use super::*;

// The owner's public key, the signed files and the marks.
#[path = "../../../../edge-gate/tests/shared/mod.rs"]
#[allow(dead_code, reason = "the rest is for the gate")]
mod signed;

use signed::{OWNER_KEY, TEST_BUILD, VERSION, config, install_id, mark};

/// Where the finished program lies. Its UID has to be able to run it.
const PROGRAM: &str = "T22D3B_PROGRAM";
const ETC: &str = "/etc/inkfoldmail";
const VAR: &str = "/var/lib/inkfoldmail";
const RUN: &str = "/run/inkfoldmail";
const AUTH: &str = "/auth";
const MARK: &str = "/var/lib/inkfoldmail/vault-auth/config-mark";
const SOCKET: &str = "/run/inkfoldmail/auth-core/socket";
const VAULT_AUTH: u32 = 47_202;
const VAULT_CORE: u32 = 47_201;

/// The files of a host, with `auth.db` and its two accounts. Removed at the end.
struct Host {
    place: Place,
}

impl Host {
    fn new() -> Self {
        // Before there is a `Host`, whose end removes them: they may be somebody's.
        for path in [ETC, VAR, RUN, AUTH] {
            assert!(!Path::new(path).exists(), "{path} is there");
        }
        let host = Self {
            place: Place::new(),
        };
        let own = Path::new(VAR).join("vault-auth");
        let directory = Path::new(SOCKET).parent().unwrap();
        for path in [
            Path::new(ETC),
            Path::new(VAR),
            &own,
            Path::new(RUN),
            directory,
        ] {
            fs::create_dir(path).unwrap();
            set_mode(path, 0o755);
        }
        fs::create_dir(AUTH).unwrap();
        belongs(&own, VAULT_AUTH, VAULT_AUTH, 0o700);
        belongs(directory, VAULT_AUTH, VAULT_CORE, 0o710);
        fs::copy(host.place.database(), database()).unwrap();
        belongs(Path::new(AUTH), VAULT_AUTH, VAULT_AUTH, 0o700);
        belongs(&database(), VAULT_AUTH, VAULT_AUTH, 0o600);
        write_file("config", &config("public", TEST_BUILD));
        write_file("owner-key", &OWNER_KEY);
        write_file("install-id", &install_id(TEST_BUILD));
        set_mark(VERSION - 1);
        host
    }

    /// The bytes of standard input for this secret (SCR-074, part 2, rule 6).
    fn input(setup: &ServerSetup) -> Vec<u8> {
        [&[0, 0, 0, 0x80][..], setup.as_bytes()].concat()
    }

    fn secret(&self) -> Vec<u8> {
        Self::input(&self.place.setup())
    }

    fn log(&self) -> PathBuf {
        self.place.0.join("log")
    }

    /// The program under its UID, with `input` on standard input and its log in a new file.
    fn start(&self, input: &[u8]) -> Program {
        let log = File::create(self.log()).unwrap();
        Program::start(input, log.into())
    }

    /// The program ends by itself with 1. Gives its log and what it left of standard input.
    fn ends(&self, input: &[u8]) -> (String, Vec<u8>) {
        let mut program = self.start(input);
        assert_eq!(program.end().code(), Some(1));
        let log = fs::read_to_string(self.log()).unwrap();
        show(&log);
        let mut left = Vec::new();
        program.stdin.read_to_end(&mut left).unwrap();
        (log, left)
    }

    #[cfg(feature = "test-install")]
    fn serving(&self, input: &[u8]) -> Program {
        let mut program = self.start(input);
        until("serving", || {
            assert!(program.child.try_wait().unwrap().is_none(), "it has ended");
            fs::read_to_string(self.log())
                .unwrap()
                .contains("message=\"serving\"")
        });
        program
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        for path in [ETC, VAR, RUN, AUTH] {
            fs::remove_dir_all(path).ok();
        }
    }
}

struct Program {
    child: Child,
    /// The end that the program reads from.
    stdin: PipeReader,
}

impl Program {
    fn start(input: &[u8], stderr: Stdio) -> Self {
        let program = std::env::var_os(PROGRAM).expect("no program");
        let (stdin, mut writer) = pipe().unwrap();
        writer.write_all(input).unwrap();
        // The writing end closes here: the input ends.
        let child = Command::new(program)
            .env_clear()
            .current_dir("/")
            .uid(VAULT_AUTH)
            .gid(VAULT_AUTH)
            .stdin(stdin.try_clone().unwrap())
            .stderr(stderr)
            .spawn()
            .unwrap();
        Self { child, stdin }
    }

    fn end(&mut self) -> ExitStatus {
        let mut status = None;
        until("the end", || {
            status = self.child.try_wait().unwrap();
            status.is_some()
        });
        status.unwrap()
    }
}

impl Drop for Program {
    fn drop(&mut self) {
        self.child.kill().ok();
        self.child.wait().ok();
    }
}

/// The log, into the output of the test, without the line of the sandbox's version: this output can be public.
fn show(log: &str) {
    print!("{}", shown(log));
}

/// The lines that `show` prints, also for the message of a failed assertion.
fn shown(log: &str) -> String {
    let lines = log.lines().filter(|line| !line.contains("landlock"));
    lines.flat_map(|line| [line, "\n"]).collect()
}

fn database() -> PathBuf {
    Path::new(AUTH).join("auth.db")
}

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

fn belongs(path: &Path, owner: u32, group: u32, mode: u32) {
    chown(path, Some(owner), Some(group)).unwrap();
    set_mode(path, mode);
}

fn write_file(name: &str, content: &[u8]) {
    let path = Path::new(ETC).join(name);
    fs::write(&path, content).unwrap();
    set_mode(&path, 0o644);
}

fn set_mark(version: u64) {
    fs::write(MARK, mark(version)).unwrap();
    belongs(Path::new(MARK), VAULT_AUTH, VAULT_AUTH, 0o600);
}

/// What is in `/auth`: nothing more than the database says that nobody has opened it.
fn in_auth() -> Vec<String> {
    let entries = fs::read_dir(AUTH).unwrap();
    entries
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect()
}

#[test]
#[ignore = "needs root and Linux"]
fn a_configuration_that_is_refused_leaves_the_database_unopened() {
    let host = Host::new();
    let good = config("public", TEST_BUILD);
    let mut unsigned = good.clone();
    unsigned[0] ^= 1;
    let mut other = install_id(TEST_BUILD);
    other[15] ^= 2;
    let before = fs::read(database()).unwrap();
    for (file, id, version, refused) in [
        (
            &unsigned,
            install_id(TEST_BUILD),
            VERSION - 1,
            Refused::Signature,
        ),
        (&good, install_id(TEST_BUILD), VERSION + 1, Refused::Older),
        (&good, other, VERSION - 1, Refused::Install),
    ] {
        write_file("config", file);
        write_file("install-id", &id);
        set_mark(version);
        let secret = host.secret();
        let (log, left) = host.ends(&secret);
        let line = refused.line();
        assert!(
            log == format!("vault-auth: refusing to start: {line}\n"),
            "{}",
            shown(&log)
        );
        assert!(left == secret, "standard input was read");
        assert_eq!(in_auth(), ["auth.db"]);
        assert!(fs::read(database()).unwrap() == before);
        assert!(!Path::new(SOCKET).exists(), "a socket was bound");
    }
}

/// The sandbox refuses after the configuration and before anything else: one line, with the words once.
#[test]
#[ignore = "needs root and Linux"]
fn a_missing_directory_of_the_socket_is_no_start() {
    let host = Host::new();
    fs::remove_dir(Path::new(SOCKET).parent().unwrap()).unwrap();
    let before = fs::read(database()).unwrap();
    let secret = host.secret();
    let (log, left) = host.ends(&secret);
    assert!(
        log == "vault-auth: refusing to start: a path of the sandbox is missing\n",
        "{}",
        shown(&log)
    );
    assert!(left == secret, "standard input was read");
    assert_eq!(in_auth(), ["auth.db"]);
    assert!(fs::read(database()).unwrap() == before);
}

#[cfg(not(feature = "test-install"))]
#[test]
#[ignore = "needs root and Linux"]
fn a_release_does_not_read_a_good_secret_and_does_not_open_the_database() {
    let host = Host::new();
    let secret = host.secret();
    let (log, left) = host.ends(&secret);
    let line = "level=\"ERROR\" program=\"vault-auth\" message=\"refusing to start: no way to unlock the login secret\"";
    assert!(
        log.contains(line) && !log.contains("test-install"),
        "{}",
        shown(&log)
    );
    assert!(left == secret, "standard input was read");
    assert_eq!(in_auth(), ["auth.db"]);
}

#[cfg(feature = "test-install")]
mod test_install {
    use std::time::{SystemTime, UNIX_EPOCH};

    use inkfold_config::TEST_MARKER;

    use super::super::client::{Cheap, Login, PASSWORD, login_finish, login_start};
    use super::*;

    /// What the caller is asked to do.
    const CALLER: &str = "T22D3B_CALLER";
    const STRANGER_UID: u32 = 47_204;
    const TEST: &str = "answers::tests::started::test_install::the_caller";

    /// What a test starts as `vault-core` or as a stranger. In any other run it does nothing.
    #[test]
    fn the_caller() {
        let Ok(task) = std::env::var(CALLER) else {
            return;
        };
        let mut core = Core::connect(Path::new(SOCKET));
        if task == "stranger" {
            // A good question, so that a caller who is let in gets an answer at once. The write may meet the end.
            let question = login_start(PHONE, &Login::<Cheap>::new(PASSWORD).ke1);
            core.0.write_all(&bytes(&question)).ok();
            assert_eq!(core.hear(), Got::Closed, "bytes for a stranger");
            return;
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        if task == "login" {
            let pair = core.log_in(PHONE, now);
            assert!(matches!(
                core.find_access(&pair.access, now),
                Got::Access { .. }
            ));
            return;
        }
        // Another secret: the client sees that the answer is not for its record, and a made-up end is refused.
        let login = Login::<Cheap>::new(PASSWORD);
        let answer = core.ask(&login_start(PHONE, &login.ke1));
        let Got::LoginAnswer(ke2) = answer else {
            panic!("no KE2: {answer:?}")
        };
        assert!(login.ke3(&ke2).is_none());
        let made_up = core.ask(&login_finish(PHONE, &[7; 64], now));
        assert_eq!(made_up, LOGIN_FAILED);
    }

    fn call(uid: u32, task: &str) {
        let output = Command::new(std::env::current_exe().unwrap())
            .args([TEST, "--exact", "--nocapture"])
            .env(CALLER, task)
            .uid(uid)
            .gid(VAULT_CORE)
            .current_dir("/")
            .output()
            .unwrap();
        assert!(output.status.success(), "{task}: {output:?}");
    }

    /// Every row of every table.
    fn stored() -> Vec<String> {
        let conn = inkfold_tenancy::open_database(&database()).unwrap();
        let sql = "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name";
        let mut statement = conn.prepare(sql).unwrap();
        let names = statement
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap();
        let rows = |name: String| {
            let sql = "SELECT 'quote(' || group_concat(name, ') || quote(') || ')' FROM pragma_table_info(?1)";
            let columns: String = conn.query_row(sql, [&name], |row| row.get(0)).unwrap();
            let sql = format!("SELECT group_concat({columns}, ';') FROM {name}");
            let rows: Option<String> = conn.query_row(&sql, [], |row| row.get(0)).unwrap();
            format!("{name}: {rows:?}")
        };
        names.map(|name| rows(name.unwrap())).collect()
    }

    /// SCR-058, steps 1 and 2, on the running program: no core file, and not dumpable, so that its `/proc` entry is
    /// root's and not its user's.
    fn is_closed_to_a_dump(program: &Program) {
        let core = |of: &str| {
            let limits = fs::read_to_string(format!("/proc/{of}/limits")).unwrap();
            let line = limits
                .lines()
                .find(|line| line.starts_with("Max core file size"));
            let words = line.unwrap().split_whitespace().skip(4).take(2);
            words.map(str::to_owned).collect::<Vec<_>>()
        };
        // Otherwise the program's limit would show nothing. The step of CI sets it.
        assert_ne!(
            core("self"),
            ["0", "0"],
            "this test has no core limit to lose"
        );
        let id = program.child.id().to_string();
        assert_eq!(core(&id), ["0", "0"]);
        assert_eq!(fs::metadata(format!("/proc/{id}/status")).unwrap().uid(), 0);
    }

    /// Card T28d, on the running program: each of its threads is under a filter of its own calls, which `main` installs
    /// with the view of the files.
    fn is_confined(program: &Program) {
        let tasks = fs::read_dir(format!("/proc/{}/task", program.child.id())).unwrap();
        for task in tasks {
            let status = fs::read_to_string(task.unwrap().path().join("status")).unwrap();
            for wall in ["NoNewPrivs:\t1", "Seccomp:\t2"] {
                assert!(status.lines().any(|line| line == wall), "{status}");
            }
        }
    }

    #[test]
    #[ignore = "needs root and Linux"]
    fn a_wrong_key_is_in_no_output() {
        let host = Host::new();
        let planted = b"planted-t22d3b!!".repeat(7);
        let input = [&[0, 0, 0, 112][..], &planted].concat();
        let (log, _) = host.ends(&input);
        assert!(log.contains("is no login secret"), "{}", shown(&log));
        assert!(!log.contains("planted-t22d3b"), "the input is in the log");
    }

    #[test]
    #[ignore = "needs root and Linux"]
    fn a_folder_that_another_process_holds_is_refused() {
        let host = Host::new();
        let folder = File::open(AUTH).unwrap();
        folder.try_lock().unwrap();
        let before = fs::read(database()).unwrap();
        let (log, _) = host.ends(&host.secret());
        assert!(
            log.contains("is held, or cannot be locked"),
            "{}",
            shown(&log)
        );
        assert_eq!(in_auth(), ["auth.db"]);
        assert!(fs::read(database()).unwrap() == before);
    }

    #[test]
    #[ignore = "needs root and Linux"]
    fn a_login_again_after_a_restart_and_none_with_another_secret() {
        let host = Host::new();
        let secret = host.secret();
        for _ in 0..2 {
            let program = host.serving(&secret);
            is_closed_to_a_dump(&program);
            is_confined(&program);
            let folder = File::open(AUTH).unwrap();
            assert!(folder.try_lock().is_err(), "the folder is not locked");
            call(VAULT_CORE, "login");
            call(STRANGER_UID, "stranger");
            drop(program);
            let log = fs::read_to_string(host.log()).unwrap();
            show(&log);
            // SCR-075, decision 7: `main` says what the sandbox enforces.
            assert!(
                log.contains("message=\"landlock "),
                "no line of the sandbox"
            );
            let marker = format!(
                "level=\"WARN\" program=\"vault-auth\" message=\"{}\"",
                TEST_MARKER.unwrap()
            );
            assert_eq!(
                log.lines().next().map(|line| line.ends_with(&marker)),
                Some(true)
            );
        }
        let before = stored();
        let other = Host::input(&ServerSetup::generate().unwrap());
        let program = host.serving(&other);
        call(VAULT_CORE, "another secret");
        drop(program);
        assert_eq!(stored(), before);
    }

    #[test]
    #[ignore = "needs root and Linux"]
    fn a_missing_database_is_refused_and_not_made() {
        let host = Host::new();
        fs::remove_file(database()).unwrap();
        let (log, _) = host.ends(&host.secret());
        assert!(
            log.contains("the login database does not open"),
            "{}",
            shown(&log)
        );
        assert_eq!(in_auth(), [""; 0]);
    }

    /// The lock of another process on the whole database, as long as this lives.
    fn holding() -> impl Drop {
        let conn = inkfold_tenancy::open_database(&database()).unwrap();
        conn.execute_batch("PRAGMA locking_mode=EXCLUSIVE; BEGIN EXCLUSIVE; COMMIT")
            .unwrap();
        // What root has made beside the database has to be the program's.
        for name in in_auth() {
            chown(
                Path::new(AUTH).join(name),
                Some(VAULT_AUTH),
                Some(VAULT_AUTH),
            )
            .unwrap();
        }
        conn
    }

    #[test]
    #[ignore = "needs root and Linux"]
    fn a_database_that_is_held_for_a_second_is_waited_for() {
        let host = Host::new();
        let held = holding();
        let release = thread::spawn(|| thread::sleep(Duration::from_secs(1)));
        let mut program = host.start(&host.secret());
        release.join().unwrap();
        assert!(program.child.try_wait().unwrap().is_none(), "it has ended");
        drop(held);
        until("serving", || {
            fs::read_to_string(host.log())
                .unwrap()
                .contains("message=\"serving\"")
        });
        call(VAULT_CORE, "login");
    }

    #[test]
    #[ignore = "needs root and Linux"]
    fn a_database_that_is_held_for_ever_is_refused() {
        let host = Host::new();
        let _held = holding();
        let (log, _) = host.ends(&host.secret());
        assert!(
            log.contains("the login database does not open"),
            "{}",
            shown(&log)
        );
        assert!(!Path::new(SOCKET).exists(), "{}", shown(&log));
    }

    /// A refusal before the log and one through it, with nobody who reads standard error.
    #[test]
    #[ignore = "needs root and Linux"]
    fn a_full_pipe_as_standard_error_does_not_hold_the_end_up() {
        let host = Host::new();
        fs::remove_file(database()).unwrap();
        for version in [VERSION - 1, VERSION + 1] {
            set_mark(version);
            let (reader, mut writer) = pipe().unwrap();
            // What a pipe of Linux holds.
            writer.write_all(&vec![0; 65_536]).unwrap();
            let since = Instant::now();
            let mut program = Program::start(&host.secret(), writer.into());
            assert_eq!(program.end().code(), Some(1));
            assert!(
                since.elapsed() < Duration::from_secs(10),
                "{:?}",
                since.elapsed()
            );
            drop(reader);
        }
    }
}
