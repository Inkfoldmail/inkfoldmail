//! The finished program on the files of a host, under its real UID (card T13b2b). Root starts these in the `musl` job of
//! CI, each in a run of its own, because they share `/etc/inkfoldmail`, `/var/lib/inkfoldmail` and `/run/inkfoldmail`.
//! They pass on Linux only. The callers are this test program once more.
//!
//! They are here and not in `tests/`, because the callers are those of [`crate::socket::tests`]. So `CARGO_BIN_EXE_` is
//! not there, and [`PROGRAM`] names the program: a build of the same kind as that of the tests.

use std::env;
use std::fs;
#[cfg(not(feature = "test-install"))]
use std::fs::File;
use std::io::{PipeReader, PipeWriter, Read, Write, pipe};
#[cfg(not(feature = "test-install"))]
use std::os::fd::OwnedFd;
use std::os::unix::fs::chown;
use std::os::unix::net::UnixListener;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use inkfold_config::TEST_MARKER;
#[cfg(not(feature = "test-install"))]
use inkfold_config::load;
#[cfg(not(feature = "test-install"))]
use inkfold_signed::ed25519::SigningKey;

use crate::dkim::tests::DOMAIN;
use crate::memory::NEEDED;
use crate::socket::tests::{Edge, Running, State, in_shell, set_mode, state};
use crate::socket::{EDGE_KEYD, PLACES, RUN};
use crate::unlock::tests::{LINK_SEED, certificate, hex, input, keys, owner, signed};
#[cfg(not(feature = "test-install"))]
use crate::unlock::{self, Locked};

#[cfg(target_os = "linux")]
mod core_file;
#[cfg(feature = "test-install")]
mod test_install;

/// Where the finished program lies. Its UID has to be able to run it.
const PROGRAM: &str = "T13B2B_PROGRAM";
const ETC: &str = "/etc/inkfoldmail";
const VAR: &str = "/var/lib/inkfoldmail";
/// As many as a configuration may have.
const DOMAINS: u8 = 7;
/// As many as fit on standard input beside a seed: 2 keys, the seed and 12 are 15 items of the 16.
const SEALED_DOMAINS: u8 = 6;
/// Whose ids this build takes (SCR-074, rule 5).
const TEST_INSTALL: bool = TEST_MARKER.is_some();

fn install_id(test_install: bool) -> [u8; 16] {
    let mut id = [0xa5; 16];
    if test_install {
        id[..12].fill(0);
    }
    id
}

/// The file of version 7. `seal_keys` stands behind the table `edge`.
fn config(install_id: [u8; 16], domains: u8, seal_keys: &str) -> Vec<u8> {
    let name = |number| match number {
        // That of the requests of `edge-out`.
        0 => DOMAIN.to_owned(),
        _ => format!("d{number}.example"),
    };
    let dkim = |number| {
        let name = name(number);
        format!(
            "[[dkim]]\ndomain = \"{name}\"\ned25519_selector = \"one\"\nrsa_selector = \"two\"\n"
        )
    };
    signed(&format!(
        "version = 7\ninstall_id = \"{}\"\n[edge]\nhost_name = \"mx.example.org\"\nsmtp_listen = \"127.0.0.1:25\"\n\
         resolver = \"127.0.0.1:53\"\npostmaster = \"anna@example.org\"\n{seal_keys}[link]\nvault = \"127.0.0.1:7443\"\n\
         vault_certificate = \"00\"\nedge_certificates = [\"{}\"]\n{}",
        hex(&install_id),
        hex(&certificate(LINK_SEED)),
        (0..domains).map(dkim).collect::<String>(),
    ))
}

fn good_config() -> Vec<u8> {
    config(install_id(TEST_INSTALL), DOMAINS, "")
}

fn good_input() -> Vec<u8> {
    input(&keys(DOMAINS))
}

/// The files of a host, with the mark of version 6, and a dead socket in each directory. Removed at the end.
struct Host {
    /// Only for the logs.
    logs: Edge,
}

impl Host {
    fn new() -> Self {
        // Before there is a `Host`, whose end removes them: they may be somebody's.
        for path in [ETC, VAR, RUN] {
            assert!(!Path::new(path).exists(), "{path} is there");
        }
        let host = Self { logs: Edge::new() };
        let own = Path::new(VAR).join("edge-keyd");
        for path in [Path::new(ETC), Path::new(VAR), &own, Path::new(RUN)] {
            fs::create_dir(path).unwrap();
            set_mode(path, 0o755);
        }
        chown(&own, Some(EDGE_KEYD), Some(EDGE_KEYD)).unwrap();
        set_mode(&own, 0o700);
        for (path, place) in directories().iter().zip(PLACES) {
            fs::create_dir(path).unwrap();
            drop(UnixListener::bind(path.join("socket")).unwrap());
            chown(path, Some(EDGE_KEYD), Some(place.group)).unwrap();
            set_mode(path, 0o710);
        }
        write_file("config", &good_config());
        write_file("owner-key", &owner().public_half());
        write_file("install-id", &install_id(TEST_INSTALL));
        set_mark(6);
        host
    }

    /// The finished program under its UID, with this limit on locked memory and any size of a core file. It has `keys` on
    /// standard input, which is not closed.
    fn start(&self, limit: &str, keys: &[u8]) -> Started {
        let program = env::var_os(PROGRAM).expect("no program");
        let limits = format!("ulimit -c unlimited && ulimit {limit}");
        let mut command = in_shell(&limits, &Command::new(program));
        let (stdin, mut writer) = pipe().unwrap();
        // A pipe has room for all of it.
        assert!(keys.len() < 32_768);
        writer.write_all(keys).unwrap();
        command
            .uid(EDGE_KEYD)
            .gid(EDGE_KEYD)
            .stdin(stdin.try_clone().unwrap());
        Started {
            daemon: self.logs.spawn(command),
            writer,
            stdin,
        }
    }

    /// The program ends by itself with 1 and these lines, has read no byte of a key, and has changed nothing. Its standard
    /// input stays open, so it did not wait for the end either.
    fn refuses(&self, limit: &str, says: impl Fn(&str) -> bool) {
        let before = host_state();
        let keys = good_input();
        let mut started = self.start(limit, &keys);
        let code = started.daemon.end();
        let log = started.daemon.log();
        println!("{log}");
        assert_eq!(code, Some(1), "{log}");
        assert!(says(&log), "{log}");
        drop(started.writer);
        let mut left = Vec::new();
        started.stdin.read_to_end(&mut left).unwrap();
        assert!(left == keys, "standard input was read: {log}");
        assert!(host_state() == before, "something was changed: {log}");
    }

    /// The same, before there is a log.
    fn refuses_with(&self, limit: &str, line: &str) {
        let line = format!("edge-keyd: refusing to start: {line}\n");
        self.refuses(limit, |log| log == line);
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        for path in [ETC, VAR, RUN] {
            fs::remove_dir_all(path).ok();
        }
    }
}

fn write_file(name: &str, content: &[u8]) {
    let path = Path::new(ETC).join(name);
    fs::write(&path, content).unwrap();
    set_mode(&path, 0o644);
}

fn set_mark(version: u64) {
    let mark = [&version.to_be_bytes()[..], &[0xee; 32]].concat();
    fs::write(mark_path(), mark).unwrap();
    chown(mark_path(), Some(EDGE_KEYD), Some(EDGE_KEYD)).unwrap();
    set_mode(&mark_path(), 0o600);
}

/// Everything that a start that is refused must not change.
fn host_state() -> (Vec<Option<State>>, Vec<u8>) {
    let paths = directories().map(|path| [path.join("socket"), path]);
    let states = paths.as_flattened().iter().map(|path| state(path));
    (states.collect(), fs::read(mark_path()).unwrap())
}

struct Started {
    daemon: Running,
    writer: PipeWriter,
    /// The end that the program reads from.
    stdin: PipeReader,
}

fn directories() -> [PathBuf; 3] {
    PLACES.map(|place| Path::new(RUN).join(place.directory))
}

fn mark_path() -> PathBuf {
    Path::new(VAR).join("edge-keyd/config-mark")
}

/// Exactly what a start needs.
fn needed() -> String {
    format!("-l {}", NEEDED / 1024)
}

/// The lines of a log without the time and the name of the program.
#[cfg_attr(
    not(any(target_os = "linux", feature = "test-install")),
    allow(dead_code)
)]
fn lines(log: &str) -> Vec<String> {
    let line = |line: &str| {
        let (_, rest) = line.split_once(" level=")?;
        Some(rest.replacen(" program=\"edge-keyd\"", "", 1))
    };
    log.lines().filter_map(line).collect()
}

/// The version of Landlock is the kernel's.
fn is_landlock(line: &str) -> bool {
    line.starts_with("\"INFO\" message=\"landlock ") && line.contains(" abi=\"")
}

/// Unsigned, changed, without DKIM, older, and another install's.
#[test]
#[ignore = "needs root and Linux"]
fn inv_8_a_configuration_that_is_refused_touches_no_directory() {
    let host = Host::new();
    let good = good_config();
    let refuses = |line| host.refuses_with(&needed(), line);

    let unsigned = [&[0; 64], &good[64..]].concat();
    let mut changed = good.clone();
    *changed.last_mut().unwrap() ^= 1;
    for file in [unsigned, changed] {
        write_file("config", &file);
        refuses("the configuration has no good signature");
    }
    // An install without DKIM does not start (ruled by the CTO, 2026-12-30).
    write_file("config", &config(install_id(TEST_INSTALL), 0, ""));
    refuses("the configuration has a wrong value or lacks a table");
    write_file("config", &good);

    set_mark(8);
    refuses("the configuration is older than the last one");
    set_mark(6);

    let mut other = install_id(TEST_INSTALL);
    other[15] ^= 1;
    write_file("install-id", &other);
    refuses("the configuration is for another install");
    // The file and the host agree, and this build takes no id of that kind (SCR-074, rule 2).
    let other = install_id(!TEST_INSTALL);
    write_file("install-id", &other);
    write_file("config", &config(other, DOMAINS, ""));
    refuses("the configuration is for another install");
}

/// SCR-058, test 3. 64 KiB are too few for the lock itself. With 1 KiB below the figure it passes, and step 4 refuses: it
/// reads the soft limit. Both come before the configuration, which is not even looked at: there is none.
#[test]
#[ignore = "needs root and Linux"]
fn inv_1_a_limit_that_is_too_low_ends_the_start_before_the_configuration() {
    let host = Host::new();
    fs::remove_file(Path::new(ETC).join("config")).unwrap();
    let line = "step 3, locked memory: the limit on locked memory (RLIMIT_MEMLOCK) is too low; \
                raise it in the unit (LimitMEMLOCK=) or in the container's settings (memlock)";
    for limit in ["-l 64".to_owned(), format!("-S -l {}", NEEDED / 1024 - 1)] {
        host.refuses_with(&limit, line);
    }
}

/// The sandbox comes before the log and the keys. The mark is raised by then, which `refuses` would call a change.
#[test]
#[ignore = "needs root and Linux"]
fn a_missing_directory_ends_the_start_at_the_sandbox() {
    let host = Host::new();
    fs::remove_dir_all(&directories()[2]).unwrap();
    let mut started = host.start(&needed(), &good_input());
    assert_eq!(started.daemon.end(), Some(1));
    let line = "edge-keyd: refusing to start: a path of the sandbox is missing\n";
    assert_eq!(started.daemon.log(), line);
}

/// SCR-074, part 2, rule 1, for an install with a seal key: without the feature nothing reads its seed either.
#[cfg(not(feature = "test-install"))]
#[test]
fn inv_2_without_the_feature_a_seed_is_not_read() {
    let public = hex(&SigningKey::from_seed(&[5; 32]).public_half());
    let seal_keys = format!("[[edge.seal_keys]]\nepoch = 1\nkey = \"{public}\"\n");
    let install = install_id(TEST_INSTALL);
    let file = config(install, SEALED_DOMAINS, &seal_keys);
    let mark = [&6_u64.to_be_bytes()[..], &[0xee; 32]].concat();
    let verified = load(&file, &owner().public_half(), &install, &mark);
    let taken = crate::take(&verified.ok().unwrap()).ok().unwrap();
    let mut items = keys(SEALED_DOMAINS);
    items.insert(2, vec![5; 32]);
    let bytes = input(&items);
    let (mut reader, mut writer) = pipe().unwrap();
    assert!(bytes.len() < 32_768);
    writer.write_all(&bytes).unwrap();
    drop(writer);
    let stdin = File::from(OwnedFd::from(reader.try_clone().unwrap()));
    let refused = unlock::unlock(stdin, &taken.dkim, &taken.link, &taken.seal_keys).err();
    assert_eq!(refused, Some(Locked::NoWay));
    let mut left = Vec::new();
    reader.read_to_end(&mut left).unwrap();
    assert!(left == bytes, "the input was read");
}

/// SCR-074, part 2, rules 1 and 8: what a release does with valid keys.
#[cfg(not(feature = "test-install"))]
#[test]
#[ignore = "needs root and Linux"]
fn inv_2_a_release_reads_no_key_and_does_not_start() {
    let host = Host::new();
    // The first start raises the mark.
    host.start(&needed(), &[]).daemon.end();
    assert_eq!(fs::read(mark_path()).unwrap()[..8], 7_u64.to_be_bytes());
    host.refuses(&needed(), |log| {
        let lines = lines(log);
        let refused = [
            "\"ERROR\" message=\"refusing to start: this version has no way to unlock its keys\"",
            "\"ERROR\" message=\"refusing to start: no durable audit\"",
        ];
        lines.len() == 3 && is_landlock(&lines[0]) && lines[1..] == refused
    });
}
