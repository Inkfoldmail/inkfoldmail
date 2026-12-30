#![forbid(unsafe_code)]
//! The program, started as on a host: as its own user, with the files at their fixed places. So it needs Linux and root,
//! and a host that has no install.
//!
//! `cfg(test)` is always on here. Clippy allows `unwrap` in helpers only where it sees that.
#![cfg(test)]

use std::fs::{self, Permissions};
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::fs::{PermissionsExt, chown};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread::sleep;
use std::time::{Duration, Instant};

mod shared;

use shared::{OWNER_KEY, TEST_BUILD, VERSION, config, hello_for, install_id, mark};

const SHARED: &str = "/etc/inkfoldmail";
const MARKS: &str = "/var/lib/inkfoldmail";
const OWN: &str = "/var/lib/inkfoldmail/edge-gate";
const MARK: &str = "/var/lib/inkfoldmail/edge-gate/config-mark";
const PROGRAM: &str = "/tmp/edge-gate-started/edge-gate";
/// The user of `edge-gate` on every host (`plan/status/T15g2.md`).
const USER: u32 = 47_107;

/// The addresses in `data/config`.
const GATE: &str = "127.0.0.1:443";
const PAGES: &str = "127.0.0.2:8080";
const VAULT: &str = "127.0.0.3:8443";
const WEB: &str = "127.0.0.4:8444";

const API_NAME: &str = "mail-api.example.org";
const WEB_NAME: &str = "webmail1.example.org";
const OTHER_NAME: &str = "webmail2.example.org";

/// There is one host, so one test at a time.
static HOST: Mutex<()> = Mutex::new(());

/// An install of this program alone. Dropping it removes it.
struct Host {
    _alone: MutexGuard<'static, ()>,
}

impl Host {
    fn new() -> Self {
        let alone = HOST.lock().unwrap_or_else(PoisonError::into_inner);
        let folder = Path::new(PROGRAM).parent().unwrap();
        // Nothing that is there is written over, or removed at the end.
        for path in [Path::new(SHARED), Path::new(MARKS), folder] {
            assert!(!path.exists(), "{} is there", path.display());
        }
        let host = Self { _alone: alone };
        for path in [Path::new(SHARED), Path::new(MARKS), folder, Path::new(OWN)] {
            fs::create_dir(path).unwrap();
            fs::set_permissions(path, Permissions::from_mode(0o755)).unwrap();
        }
        fs::set_permissions(OWN, Permissions::from_mode(0o700)).unwrap();
        chown(OWN, Some(USER), Some(USER)).unwrap();
        fs::copy(env!("CARGO_BIN_EXE_edge-gate"), PROGRAM).unwrap();
        fs::set_permissions(PROGRAM, Permissions::from_mode(0o755)).unwrap();
        host
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        for path in [SHARED, MARKS, "/tmp/edge-gate-started"] {
            fs::remove_dir_all(path).ok();
        }
    }
}

/// The files of the host, and the mark of the program.
fn write_files(config: &[u8], install_id: &[u8], mark: &[u8]) {
    let files = [
        ("config", config),
        ("owner-key", &OWNER_KEY),
        ("install-id", install_id),
    ];
    for (name, bytes) in files {
        let path = Path::new(SHARED).join(name);
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o644)).unwrap();
    }
    fs::write(MARK, mark).unwrap();
    chown(MARK, Some(USER), Some(USER)).unwrap();
    fs::set_permissions(MARK, Permissions::from_mode(0o600)).unwrap();
}

/// Gives the program the right to bind a port below 1024, and no other.
fn allow_low_ports() {
    let set = Command::new("setcap")
        .args(["cap_net_bind_service=ep", PROGRAM])
        .status();
    assert!(set.unwrap().success());
}

fn command() -> Command {
    let mut command = Command::new(PROGRAM);
    command
        .uid(USER)
        .gid(USER)
        .current_dir("/")
        .stdin(Stdio::null());
    command
}

/// It must say `line` and nothing else, and fail.
fn expect_refusal(line: &str) {
    let Output {
        status,
        stdout,
        stderr,
    } = command().output().unwrap();
    let said = String::from_utf8(stderr).unwrap();
    assert_eq!(said, format!("edge-gate: refusing to start: {line}\n"));
    assert_eq!(status.code(), Some(1));
    assert_eq!(stdout, b"");
}

/// The running program. Dropping it ends it.
struct Gate(Child);

impl Gate {
    /// All that it has written. It ends here.
    fn log(mut self) -> String {
        self.0.kill().unwrap();
        self.0.wait().unwrap();
        let mut log = String::new();
        let mut stderr = self.0.stderr.take().unwrap();
        stderr.read_to_string(&mut log).unwrap();
        log
    }
}

impl Drop for Gate {
    fn drop(&mut self) {
        self.0.kill().ok();
        self.0.wait().ok();
    }
}

/// A connection to the gate, which may still be starting.
fn client() -> TcpStream {
    let start = Instant::now();
    loop {
        match TcpStream::connect(GATE) {
            Ok(stream) => {
                let limit = Some(Duration::from_secs(20));
                stream.set_read_timeout(limit).unwrap();
                return stream;
            }
            Err(error) => assert!(start.elapsed() < Duration::from_secs(20), "{error}"),
        }
        sleep(Duration::from_millis(20));
    }
}

/// A place behind the gate.
fn place(at: &str) -> TcpListener {
    let listener = TcpListener::bind(at).unwrap();
    listener.set_nonblocking(true).unwrap();
    listener
}

fn nobody_came(listener: &TcpListener) -> bool {
    listener
        .accept()
        .is_err_and(|error| error.kind() == ErrorKind::WouldBlock)
}

fn accepted(listener: &TcpListener) -> TcpStream {
    let start = Instant::now();
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).unwrap();
                let limit = Some(Duration::from_secs(20));
                stream.set_read_timeout(limit).unwrap();
                return stream;
            }
            Err(error) => {
                assert_eq!(error.kind(), ErrorKind::WouldBlock);
                assert!(start.elapsed() < Duration::from_secs(20), "nobody came");
            }
        }
        sleep(Duration::from_millis(20));
    }
}

/// How many connections may wait at the port of the gate, as `ss` prints it before the address.
fn backlog() -> String {
    let output = Command::new("ss").arg("-Hltn").output().unwrap();
    let list = String::from_utf8(output.stdout).unwrap();
    let words = list
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .find(|words| words.contains(&GATE))
        .unwrap();
    let at = words.iter().position(|word| *word == GATE).unwrap();
    words[at - 1].to_owned()
}

/// A client that asks for `name` talks with `to`, byte for byte in both directions.
fn passes(name: &str, to: &TcpListener) {
    let up = [&hello_for(name)[..], &[0xa5; 5_000]].concat();
    let down: Vec<u8> = up.iter().rev().copied().collect();
    let mut client = client();
    client.write_all(&up).unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    let mut far = accepted(to);
    let mut got = Vec::new();
    far.read_to_end(&mut got).unwrap();
    assert!(got == up, "{name}");
    far.write_all(&down).unwrap();
    drop(far);
    got.clear();
    client.read_to_end(&mut got).unwrap();
    assert!(got == down, "{name}");
}

#[test]
#[ignore = "needs Linux, root and a host without an install; the musl job runs it"]
fn inv_8_a_refused_configuration_binds_nothing_and_leaves_the_mark() {
    let _host = Host::new();
    allow_low_ports();
    // The port is taken, so a program that tried to bind it would say that instead.
    let _taken = TcpListener::bind(GATE).unwrap();
    let id = install_id(TEST_BUILD);
    let old = mark(VERSION - 1);
    let refuses = |file: &[u8], id: &[u8], mark: &[u8], line| {
        write_files(file, id, mark);
        expect_refusal(line);
        assert_eq!(fs::read(MARK).unwrap(), mark, "{line}");
    };

    let mut unsigned = config("public", TEST_BUILD);
    unsigned[0] ^= 1;
    let line = "the configuration has no good signature";
    refuses(&unsigned, &id, &old, line);
    let line = "the configuration is older than the last one";
    refuses(&config("public", TEST_BUILD), &id, &mark(VERSION + 1), line);
    let mut another = id;
    another[15] ^= 0x80;
    let line = "the configuration is for another install";
    refuses(&config("public", TEST_BUILD), &another, &old, line);
    // Here the file and the host agree. Only the kind of build is wrong (SCR-074, rule 2).
    let kind = !TEST_BUILD;
    refuses(&config("public", kind), &install_id(kind), &old, line);
    let value = "the configuration has a wrong value or lacks a table";
    let web_name = "the web name is one that the gate cannot send to the web app";
    for (file, line) in [
        (
            "tailnet",
            "with private access and no web name the gate has nothing to serve",
        ),
        ("web-is-api", value),
        ("web-is-host", web_name),
        ("web-is-mail-api", web_name),
        ("web-without-edge", value),
    ] {
        refuses(&config(file, TEST_BUILD), &id, &old, line);
    }

    // With a good file it is the port that stops it, so a file that is good reaches the bind.
    write_files(&config("public", TEST_BUILD), &id, &old);
    expect_refusal("the port cannot be bound");
}

#[test]
#[ignore = "needs Linux, root and a host without an install; the musl job runs it"]
fn without_the_right_to_bind_a_low_port_it_does_not_start() {
    let _host = Host::new();
    write_files(
        &config("public", TEST_BUILD),
        &install_id(TEST_BUILD),
        &mark(VERSION - 1),
    );
    expect_refusal("the port cannot be bound");
}

/// The version of Landlock of this kernel, asked without the code under test. It confines the thread that asks, and no
/// other.
#[cfg(target_os = "linux")]
fn landlock_abi() -> i32 {
    use landlock::{ABI, Access, AccessFs, Ruleset, RulesetAttr, RulesetCreatedAttr};
    std::thread::spawn(|| {
        let all = Ruleset::default().handle_access(AccessFs::from_all(ABI::V1));
        let status = all.unwrap().create().unwrap().restrict_self().unwrap();
        match status.landlock {
            landlock::LandlockStatus::Available { effective_abi, .. } => effective_abi as i32,
            other => panic!("the kernel of this test has no Landlock: {other:?}"),
        }
    })
    .join()
    .unwrap()
}

/// The test below needs Linux.
#[cfg(not(target_os = "linux"))]
fn landlock_abi() -> i32 {
    0
}

/// The line of the sandbox in the log, for this version (SCR-075, decision 7).
fn sandbox_line(abi: i32) -> String {
    let (level, message) = match abi {
        1..=3 => ("WARN", "landlock does not enforce: tcp ports"),
        4..=8 => (
            "INFO",
            "landlock lacks rights of a later version, and the filter of system calls covers them",
        ),
        _ => ("INFO", "landlock enforces the whole view"),
    };
    format!("level=\"{level}\" program=\"edge-gate\" message=\"{message}\" abi=\"{abi}\"")
}

#[test]
#[ignore = "needs Linux, root and a host without an install; the musl job runs it"]
fn inv_13_a_started_gate_passes_each_name_to_its_place_without_a_capability() {
    let _host = Host::new();
    allow_low_ports();
    let (pages, vault, web) = (place(PAGES), place(VAULT), place(WEB));
    for (file, api_goes_to, web_goes_to, names) in [
        ("public", &vault, &pages, 1),
        ("public-web", &vault, &web, 2),
        ("tailnet-web", &pages, &web, 1),
    ] {
        write_files(
            &config(file, TEST_BUILD),
            &install_id(TEST_BUILD),
            &mark(VERSION - 1),
        );
        let gate = Gate(command().stderr(Stdio::piped()).spawn().unwrap());
        for (name, to) in [
            (API_NAME, api_goes_to),
            (WEB_NAME, web_goes_to),
            (OTHER_NAME, &pages),
        ] {
            passes(name, to);
            assert!([&pages, &vault, &web].into_iter().all(nobody_came));
        }

        let backlog = backlog();
        println!("{file}: backlog {backlog}");
        assert_eq!(backlog, "128");
        let threads: Vec<_> = fs::read_dir(format!("/proc/{}/task", gate.0.id()))
            .unwrap()
            .map(|thread| fs::read_to_string(thread.unwrap().path().join("status")).unwrap())
            .collect();
        println!("{file}: {} threads", threads.len());
        // The main one, and the one of the log.
        assert_eq!(threads.len(), 2);
        for status in threads {
            assert!(status.contains(&format!("\nUid:\t{USER}\t{USER}\t{USER}\t{USER}\n")));
            for set in ["CapInh", "CapPrm", "CapEff", "CapAmb"] {
                let line = format!("{set}:\t0000000000000000");
                assert!(status.lines().any(|has| has == line), "{status}");
                println!("{line}");
            }
            for line in ["NoNewPrivs:\t1", "Seccomp:\t2"] {
                assert!(status.lines().any(|has| has == line), "{status}");
                println!("{line}");
            }
        }
        assert_eq!(fs::read(MARK).unwrap()[..8], VERSION.to_be_bytes());

        let log = gate.log();
        let line = format!("message=\"starting to listen\" vault_names=\"{names}\"\n");
        assert!(log.ends_with(&line), "{log}");
        let first = log.lines().next().unwrap();
        assert_eq!(
            first.contains("disposable keys, never real mail"),
            TEST_BUILD
        );
        assert_eq!(log.lines().count(), 2 + usize::from(TEST_BUILD));
        let sandbox = log.lines().nth(usize::from(TEST_BUILD)).unwrap();
        assert!(sandbox.ends_with(&sandbox_line(landlock_abi())), "{log}");
        println!("{sandbox}");
        // Neither a name nor an address (INV-7).
        assert!(
            !log.contains("example") && !log.contains("127.0.0."),
            "{log}"
        );
    }
}
