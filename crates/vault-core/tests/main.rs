#![forbid(unsafe_code)]
//! The program itself. Without the files of a host it refuses, here and everywhere. The tests with `ignore` put a host on
//! the machine and run the program at its real paths under its own UID (card T20d1a, "Tests", layer 2): they need root and
//! Linux, and the job `musl` runs them.

use std::process::Command;

// `cfg(test)` so that clippy knows these for tests.
#[cfg(test)]
#[cfg(unix)]
#[path = "../src/start/fixtures.rs"]
#[cfg_attr(
    not(feature = "test-install"),
    expect(dead_code, reason = "a release has no client key")
)]
mod fixtures;

#[test]
fn the_program_says_why_and_fails_whatever_its_arguments() {
    let line = if cfg!(target_os = "linux") {
        "vault-core: refusing to start: a file of the configuration is missing or is not as it must be\n"
    } else {
        "vault-core: refusing to start: only Linux can protect the memory of this process\n"
    };
    for arguments in [&[][..], &["--help"], &["--config", "/dev/null"]] {
        let output = Command::new(env!("CARGO_BIN_EXE_vault-core"))
            .args(arguments)
            .output()
            .unwrap();
        assert!(!output.status.success(), "{arguments:?}");
        assert_eq!(output.stdout, b"", "{arguments:?}");
        assert_eq!(String::from_utf8_lossy(&output.stderr), line);
    }
}

#[cfg(test)]
#[cfg(unix)]
mod as_root {
    use std::fs::{self, File};
    #[cfg(feature = "test-install")]
    use std::io::Read;
    use std::io::Write;
    #[cfg(feature = "test-install")]
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::fs::{PermissionsExt, chown};
    #[cfg(feature = "test-install")]
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::CommandExt;
    use std::path::Path;
    use std::process::{Child, ChildStdin, Command, Stdio};
    use std::thread::sleep;
    use std::time::{Duration, Instant};
    #[cfg(feature = "test-install")]
    use std::time::{SystemTime, UNIX_EPOCH};

    use ed25519_dalek::{Signer, SigningKey};
    use inkfold_config::TEST_MARKER;
    use inkfold_tenancy::system::SystemDb;

    use super::fixtures::{DIRECTORY_SEED, SEED, certificate, input, pkcs8};

    /// The finished program, where every user can run it.
    const PROGRAM: &str = "T20D_PROGRAM";
    const USER: u32 = 47_201;
    const OPERATOR: u32 = 47_205;
    const ETC: &str = "/etc/inkfoldmail";
    const VAR: &str = "/var/lib/inkfoldmail";
    const DATA: &str = "/data";
    const RUN: &str = "/run/inkfoldmail";
    const HEALTH: &str = "/run/inkfoldmail/vault-health";
    const SOCKET: &str = "/run/inkfoldmail/vault-health/socket";
    const AUTH: &str = "/run/inkfoldmail/auth-core";
    const AUTH_USER: u32 = 47_202;
    const MARK: &str = "/var/lib/inkfoldmail/vault-core/config-mark";
    const LOG: &str = "/tmp/t20d-log";

    /// The public half of the key of the link, as `certificate` has it, and that of an edge. The vault refuses its own key
    /// as the pin of an edge.
    const OWN_PUBLIC: &str = "a186b06137782fa3d7561e192859cb3a09f6331d2bff92c24d158651a8a9cc81";
    const EDGE_PUBLIC: &str = "48a3e244c7c9eee6a2960aed75280d370b4f0bdaa9719a09e1d295e1d3c4b000";
    /// The key of the clients, in PKCS#8, and its certificate, as `http/tls/tests.rs` makes them. Published, and
    /// never used outside a test.
    #[cfg(feature = "test-install")]
    const CLIENT_KEY: &str = "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b02010104207c436e39e227be9ed99cbb9dab4b15b0ca188456d9d9b515510042e99038df7ba1440342000437e766da2f6ae15595814adfe13a673d3945fd3793c96462492526acbd0a5778cd704a7f55f15c8627ca380e215fee158722533cc2b02deb40a0a9e9931f33c8";
    const CLIENT_CERTIFICATE: &str = "3081fb3081aea003020102020101300506032b6570300f310d300b06035504030c04746573743020170d3230303130313030303030305a180f32303939303130313030303030305a300f310d300b06035504030c04746573743059301306072a8648ce3d020106082a8648ce3d0301070342000437e766da2f6ae15595814adfe13a673d3945fd3793c96462492526acbd0a5778cd704a7f55f15c8627ca380e215fee158722533cc2b02deb40a0a9e9931f33c8300506032b657003410000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

    /// The key that signs the configuration here. Disposable.
    fn owner() -> SigningKey {
        SigningKey::from_bytes(&[7; 32])
    }

    /// The id of an install of the kind that this build takes, and another one of the same kind.
    fn install_ids() -> [[u8; 16]; 2] {
        if TEST_MARKER.is_some() {
            [1, 2].map(|last| {
                let mut id = [0; 16];
                id[15] = last;
                id
            })
        } else {
            [
                [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
                [7; 16],
            ]
        }
    }

    /// Version 7, with the link, the clients and the Directory key.
    fn config() -> Vec<u8> {
        let id = format!("{:032x}", u128::from_be_bytes(install_ids()[0]));
        let certificate = certificate();
        // The public half of `DIRECTORY_SEED`, by the crate that signs with it.
        let directory = inkfold_signed::ed25519::SigningKey::from_seed(DIRECTORY_SEED)
            .public_half()
            .iter()
            .fold(String::new(), |hex, byte| format!("{hex}{byte:02x}"));
        let edge = certificate.replace(OWN_PUBLIC, EDGE_PUBLIC);
        assert_ne!(edge, certificate);
        let toml = format!(
            "version = 7\ninstall_id = \"{id}\"\naccess = \"tailnet\"\n\
             [link]\nvault = \"127.0.0.1:7443\"\n\
             vault_certificate = \"{certificate}\"\nedge_certificates = [\"{edge}\"]\n\
             [client]\nlisten = \"127.0.0.1:8444\"\napi_name = \"mail-api.example.org\"\n\
             certificate = \"{CLIENT_CERTIFICATE}\"\n\
             [vault]\ndirectory_key = \"{directory}\"\n"
        );
        // SCR-033, decisions 2 and 4: the signature, then the text.
        let length = (toml.len() as u64).to_be_bytes();
        let message = [b"inkfoldmail/v1/sig/config", &length[..], toml.as_bytes()].concat();
        [&owner().sign(&message).to_bytes()[..], toml.as_bytes()].concat()
    }

    fn set(path: &str, user: u32, group: u32, mode: u32) {
        chown(path, Some(user), Some(group)).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn file(path: &str, bytes: &[u8], user: u32, mode: u32) {
        fs::write(path, bytes).unwrap();
        set(path, user, user, mode);
    }

    fn mark(version: u64) {
        let bytes = [&version.to_be_bytes()[..], &[0xee; 32]].concat();
        file(MARK, &bytes, USER, 0o600);
    }

    /// A vault on this machine, which is thrown away. Its end removes it.
    struct Host;

    impl Host {
        fn new() -> Self {
            // Before there is a `Host`, whose end removes them: they may be somebody's.
            for path in [ETC, VAR, DATA, RUN] {
                assert!(!Path::new(path).exists(), "{path} is there");
            }
            let host = Self;
            let own = format!("{VAR}/vault-core");
            for path in [ETC, VAR, &own, DATA, RUN, HEALTH] {
                fs::create_dir(path).unwrap();
                set(path, 0, 0, 0o755);
            }
            set(&own, USER, USER, 0o700);
            set(DATA, USER, USER, 0o700);
            // The deployment makes them, and the sandbox has a rule on each.
            for folder in ["accounts", "snapshots"] {
                let folder = format!("{DATA}/{folder}");
                fs::create_dir(&folder).unwrap();
                set(&folder, USER, USER, 0o700);
            }
            set(HEALTH, USER, OPERATOR, 0o710);
            // The folder of the socket of `vault-auth`, which the sandbox has a rule on. Nothing listens there.
            fs::create_dir(AUTH).unwrap();
            set(AUTH, AUTH_USER, USER, 0o710);
            file(&format!("{ETC}/config"), &config(), 0, 0o644);
            let public = owner().verifying_key().to_bytes();
            file(&format!("{ETC}/owner-key"), &public, 0, 0o644);
            file(&format!("{ETC}/install-id"), &install_ids()[0], 0, 0o644);
            mark(6);
            let system = format!("{DATA}/system.db");
            drop(SystemDb::create(Path::new(&system), 1_800_000_000).unwrap());
            // Everything that root left there: a `-wal` or `-shm` that the program may not write is a refusal.
            for entry in fs::read_dir(DATA).unwrap() {
                chown(entry.unwrap().path(), Some(USER), Some(USER)).unwrap();
            }
            host
        }

        #[expect(
            clippy::unused_self,
            reason = "there is a program to start only on a host"
        )]
        fn start(&self, keys: &[u8]) -> Started {
            let program = std::env::var_os(PROGRAM).expect("no program");
            let mut command = Command::new("sh");
            command
                // Core files as large as may be, so that only the program can turn them off.
                .args([
                    "-c",
                    "ulimit -S -c \"$(ulimit -H -c)\"; ulimit -n 8192 && exec \"$0\"",
                ])
                .arg(program)
                .stdin(Stdio::piped())
                .stderr(File::create(LOG).unwrap())
                .uid(USER)
                .gid(USER);
            let mut child = command.spawn().unwrap();
            let mut stdin = child.stdin.take().unwrap();
            // A program that refuses before step 6 may be gone already.
            stdin.write_all(keys).ok();
            Started {
                child,
                stdin: Some(stdin),
            }
        }
    }

    impl Drop for Host {
        fn drop(&mut self) {
            for path in [ETC, VAR, DATA, RUN] {
                fs::remove_dir_all(path).ok();
            }
            fs::remove_file(LOG).ok();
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
    }

    impl Drop for Started {
        fn drop(&mut self) {
            self.child.kill().ok();
            self.child.wait().ok();
        }
    }

    fn log() -> String {
        let log = fs::read_to_string(LOG).unwrap();
        assert!(!log.contains("planted-marker"), "{log}");
        log
    }

    fn until(what: &str, mut done: impl FnMut() -> bool) {
        let limit = Instant::now() + Duration::from_secs(30);
        while !done() {
            assert!(
                Instant::now() < limit,
                "no end of waiting for {what}: {}",
                log()
            );
            sleep(Duration::from_millis(10));
        }
    }

    /// Whether nobody holds the lock of `/data`.
    fn free() -> bool {
        File::open(DATA).unwrap().try_lock().is_ok()
    }

    #[cfg(feature = "test-install")]
    fn refuses(host: &Host, line: &str) {
        let mut started = host.start(&[]);
        until("the end", || started.child.try_wait().unwrap().is_some());
        assert_eq!(started.child.wait().unwrap().code(), Some(1));
        assert!(log().ends_with(&format!("{line}\n")), "{}", log());
        assert!(free());
        assert!(!Path::new(SOCKET).exists());
    }

    #[cfg(feature = "test-install")]
    fn healthy() -> bool {
        let Ok(mut socket) = UnixStream::connect(SOCKET) else {
            return false;
        };
        let asked = socket.write_all(b"GET /healthz HTTP/1.1\r\nHost: v\r\n\r\n");
        let mut answer = String::new();
        asked.is_ok()
            && socket.read_to_string(&mut answer).is_ok()
            && answer.ends_with("{\"state\":\"serving\"}")
    }

    /// SCR-075, test 4: every thread of the program has its filter, can gain no privilege and has no capability.
    #[cfg(feature = "test-install")]
    fn every_thread_is_confined(program: u32) {
        let threads: Vec<_> = fs::read_dir(format!("/proc/{program}/task"))
            .unwrap()
            .map(|thread| fs::read_to_string(thread.unwrap().path().join("status")).unwrap())
            .collect();
        // The main one, and the one of the log.
        assert!(threads.len() >= 2, "{}", threads.len());
        for status in threads {
            for set in ["CapInh", "CapPrm", "CapEff", "CapAmb"] {
                let line = format!("{set}:\t0000000000000000");
                assert!(status.lines().any(|has| has == line), "{status}");
            }
            for line in ["NoNewPrivs:\t1", "Seccomp:\t2"] {
                assert!(status.lines().any(|has| has == line), "{status}");
            }
        }
    }

    #[cfg(feature = "test-install")]
    fn keys() -> Vec<u8> {
        input(&[
            &pkcs8(SEED),
            &super::fixtures::unhex(CLIENT_KEY),
            DIRECTORY_SEED,
        ])
    }

    #[cfg(feature = "test-install")]
    fn serves(host: &Host) {
        let mut started = host.start(&keys());
        started.stdin = None;
        until("serving", healthy);
        every_thread_is_confined(started.child.id());
        let first = log().lines().next().unwrap().to_owned();
        assert!(first.contains(TEST_MARKER.unwrap()), "{first}");
    }

    #[cfg(feature = "test-install")]
    #[test]
    #[ignore = "needs root and Linux"]
    fn inv_8_without_a_valid_configuration_nothing_is_opened() {
        let host = Host::new();
        let config_path = format!("{ETC}/config");
        let refused = "vault-core: refusing to start: the configuration";

        let mut unsigned = config();
        unsigned[0] ^= 1;
        file(&config_path, &unsigned, 0, 0o644);
        refuses(&host, &format!("{refused} has no good signature"));
        file(&config_path, &config(), 0, 0o644);

        mark(8);
        refuses(&host, &format!("{refused} is older than the last one"));
        mark(6);

        file(&format!("{ETC}/install-id"), &install_ids()[1], 0, 0o644);
        refuses(&host, &format!("{refused} is for another install"));
        file(&format!("{ETC}/install-id"), &install_ids()[0], 0, 0o644);
        serves(&host);
    }

    #[cfg(feature = "test-install")]
    #[test]
    #[ignore = "needs root and Linux"]
    fn a_kill_while_it_waits_for_its_key_and_the_next_start_serves() {
        let host = Host::new();
        {
            let started = host.start(&[]);
            until("step 6", || log().contains("message=\"landlock "));
            sleep(Duration::from_secs(1));
            let tasks = format!("/proc/{}/task", started.child.id());
            // The main thread and the log's.
            assert_eq!(fs::read_dir(tasks).unwrap().count(), 2);
            // Step 1: no core file, and not dumpable.
            let process = format!("/proc/{}", started.child.id());
            let limits = fs::read_to_string(format!("{process}/limits")).unwrap();
            let core = limits
                .lines()
                .find_map(|line| line.strip_prefix("Max core file size"))
                .unwrap();
            let core: Vec<_> = core.split_whitespace().take(2).collect();
            assert_eq!(core, ["0", "0"]);
            // The files of a process that is not dumpable belong to root, and not to its user.
            let status = fs::metadata(format!("{process}/status")).unwrap();
            assert_eq!(status.uid(), 0);
            assert!(free());
            assert!(!Path::new(SOCKET).exists());
        }
        serves(&host);
        // Steps 1 to 5 have no place to stop at, since `cfg(test)` is off in the program: kills at moments that
        // nobody chose.
        for _ in 0..50 {
            let mut started = host.start(&keys());
            // Closed, so that a kill can land anywhere in the start.
            started.stdin = None;
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
            sleep(Duration::from_micros(
                u64::from(now.subsec_nanos()) % 100_000,
            ));
            drop(started);
        }
        serves(&host);
    }

    #[cfg(not(feature = "test-install"))]
    #[test]
    #[ignore = "needs root and Linux"]
    fn a_program_without_the_feature_refuses_at_step_6() {
        let host = Host::new();
        // Card T28e1: anything at `/data/auth` refuses at step 4, in every build (SCR-104, change 6).
        let auth = format!("{DATA}/auth");
        fs::create_dir(&auth).unwrap();
        let mut refused = host.start(&input(&[&pkcs8(SEED), DIRECTORY_SEED]));
        until("the end", || refused.child.try_wait().unwrap().is_some());
        assert_eq!(refused.child.wait().unwrap().code(), Some(1));
        let line = "vault-core: refusing to start: there is something at /data/auth: the login records belong in /auth, outside /data\n";
        assert_eq!(log(), line);
        fs::remove_dir(auth).unwrap();
        let mut started = host.start(&input(&[&pkcs8(SEED), DIRECTORY_SEED]));
        until("the end", || started.child.try_wait().unwrap().is_some());
        assert_eq!(started.child.wait().unwrap().code(), Some(1));
        let line = "message=\"refusing to start: this version has no way to unlock its keys\"\n";
        assert!(log().ends_with(line), "{}", log());
        assert!(free());
        assert!(!Path::new(SOCKET).exists());
    }
}
