#![forbid(unsafe_code)]
#![cfg(unix)]
//! The test install (card T31a1). What is ignored runs in the `musl` job of CI only, each test by its name in a run of its
//! own, as root on a machine that is thrown away: it makes and removes `/etc/inkfoldmail`, `/data` and three more.
//! **Never run the ignored tests on a machine that is kept.** Without the variable of the step they refuse.
//!
//! No daemon on `main` reads a configuration yet. So **stand-ins** take their places: this same program, started again by
//! the harness under the name and the user of a daemon, which calls `inkfold_config::installed` as a daemon will.

/// A module, because `clippy.toml` lets only tests unwrap, and not the functions beside them.
#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::{self, ErrorKind, Read, Write};
    use std::net::TcpStream;
    use std::ops::Deref;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::os::unix::process::ExitStatusExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};
    use std::sync::mpsc;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
    use std::{env, fs, net, process, thread};

    use ed25519_dalek::SigningKey;
    use inkfold_authsvc::database::AuthDb;
    use inkfold_authsvc::tokens::Rules;
    use inkfold_config::{Error, Program, TEST_MARKER, Verified, installed, load};
    use inkfold_tenancy::system::SystemDb;
    use inkfold_testkit::install::{
        DATA, DisposableKeys, Install, LOGS, PLACES, PROGRAMS, RUN, THROWAWAY, contains,
        in_an_install, items, mark, mark_of, pkcs8, signed,
    };

    /// The folder of the programs that the step of CI has built.
    const BUILT: &str = "T31A1_PROGRAMS";
    const LIMIT: Duration = Duration::from_secs(20);
    /// How the folders of the stand-ins begin, in the system's folder for temporary files.
    const STAND_INS: &str = "inkfold-stand-ins-";

    // ---- Without an install: these run everywhere.

    /// The worked example of SCR-033, computed there without our code.
    #[test]
    fn the_signed_file_and_its_mark_are_those_of_scr_033() {
        let owner = SigningKey::from_bytes(&[7; 32]);
        let toml = "version = 7\ninstall_id = \"000102030405060708090a0b0c0d0e0f\"\n";
        let file = signed(&owner, toml);
        assert_eq!(
            hex(&file[..64]),
            "8ace6e2e9a7bfc565d62b7da4173116b770bfd462e762a9c8d03aecfabec36d8\
             415aa291f8601e00bccd5e4995831a2cba8a2f69946b745903fbd61876f63500"
        );
        assert_eq!(&file[64..], toml.as_bytes());
        assert_eq!(
            hex(&mark(7, &file)),
            "00000000000000070c66f38481c93da4ed2b8a1a01ce4924b520e5b9a6c890c502ef32bf168df963"
        );
    }

    #[test]
    fn the_configuration_has_what_each_program_takes() {
        let keys = DisposableKeys::random().unwrap();
        let mut id = [0; 16];
        id[12..].copy_from_slice(&[1, 2, 3, 4]);
        let file = keys.configuration(2, id);
        let key = keys.owner.verifying_key().to_bytes();
        let first = mark(1, &keys.configuration(1, id));
        let verified = load(&file, &key, &id, &first).unwrap();
        assert_eq!((verified.version(), verified.install_id()), (2, &id));
        assert_eq!(verified.mark()[..], mark(2, &file));
        for (name, _) in PROGRAMS {
            assert_eq!(takes(program(name))(&verified), Ok(()), "{name}");
        }
        let link = verified.link().unwrap();
        for (shown, key) in [
            (&link.vault_certificate, &keys.vault_link),
            (&link.edge_certificates[0], &keys.edge_link),
        ] {
            assert!(contains(shown, key.verifying_key().as_bytes()));
        }
        let directory = keys.directory.verifying_key().to_bytes();
        assert_eq!(verified.vault().unwrap().directory_key, directory);
    }

    #[test]
    fn two_installs_share_no_key() {
        let all = |keys: DisposableKeys| {
            [keys.owner, keys.directory, keys.edge_link, keys.vault_link].map(|key| key.to_bytes())
        };
        let mut seen = [
            all(DisposableKeys::random().unwrap()),
            all(DisposableKeys::random().unwrap()),
        ]
        .concat();
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen.len(), 8);
    }

    /// The example key of RFC 8410, 10.3, and the sum of SCR-074, part 2.
    #[test]
    fn a_key_goes_in_as_pkcs8_with_its_length_before_it() {
        let seed = b"\xd4\xee\x72\xdb\xf9\x13\x58\x4a\xd5\xb6\xd8\xf1\xf7\x69\xf8\xad\
            \x3a\xfe\x7c\x28\xcb\xf1\xd4\xfb\xe0\x97\xa8\x8f\x44\x75\x58\x42";
        let expected = [
            &b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20"[..],
            seed,
        ];
        assert_eq!(pkcs8(&SigningKey::from_bytes(seed)), expected.concat());

        let input = items(&[vec![9; 128]]).unwrap();
        assert_eq!(input.len(), 132);
        assert_eq!(input[..5], [0, 0, 0, 0x80, 9]);
        assert_eq!(
            items(&[vec![], vec![7]]).unwrap(),
            [0, 0, 0, 0, 0, 0, 0, 1, 7]
        );
        assert_eq!(items(&[]).unwrap(), [] as [u8; 0]);
    }

    #[test]
    fn a_part_is_found_at_each_place_and_only_whole() {
        assert!(contains(b"abc", b"a") && contains(b"abc", b"bc") && contains(b"abc", b"abc"));
        assert!(!contains(b"abc", b"ac") && !contains(b"abc", b"abcd") && !contains(b"", b"a"));
    }

    // ---- With an install: as root, in CI.

    /// Stage 1 of the card, with a stand-in for each program: the six cases of its configuration.
    #[test]
    #[ignore = "root, on a machine that is thrown away"]
    fn inv_8_each_program_takes_the_right_files_and_refuses_the_five_others() {
        // The search that has to find the marker in a test build (SCR-074, rule 4).
        let marker = TEST_MARKER.expect("built with inkfold-config/test-install");
        assert!(contains(
            &fs::read(env::current_exe().unwrap()).unwrap(),
            marker.as_bytes()
        ));

        let folder = StandIns::new("configuration");
        in_an_install(|install| {
            let id = install.id;
            assert_eq!(id[..12], [0; 12]);
            let file = |version| install.keys.configuration(version, id);
            let [first, right, newer] = [file(1), file(2), file(3)];
            let mut unsigned = right.clone();
            unsigned[0] ^= 1;
            let mut other = id;
            other[15] ^= 1;
            let others = install.keys.configuration(2, other);

            for (name, user) in PROGRAMS {
                refuses(install, &folder, name, &unsigned, Error::Signature)?;
                refuses(install, &folder, name, &others, Error::Install)?;
                install.set_mark(name, &mark(3, &newer))?;
                refuses(install, &folder, name, &right, Error::Older)?;
                fs::remove_file(mark_of(name))?;
                refuses(install, &folder, name, &right, Error::Files)?;

                install.set_mark(name, &mark(1, &first))?;
                install.place(&right)?;
                install.start(&folder, name, &[])?;
                assert!(
                    install.ended(name, LIMIT)?.success(),
                    "{}",
                    install.log(name)?
                );
                assert_eq!(fs::read(mark_of(name))?, mark(2, &right), "{name}");
                assert_eq!(fs::metadata(mark_of(name))?.uid(), user);

                refuses(install, &folder, name, &first, Error::Older)?;
                println!("{name}: the six cases");
            }
            Ok(())
        })
        .unwrap();
        drop(folder);
        nothing_is_left();
    }

    /// Written from SCR-059 (S1 and S2), SCR-064, SCR-102 and the rulings in `plan/status/T31a1.md`, and not from the code.
    #[test]
    #[ignore = "root, on a machine that is thrown away"]
    fn each_folder_has_the_owner_the_group_and_the_mode_of_the_texts() {
        in_an_install(|_| {
            for (path, owner, group, mode) in [
                ("/etc/inkfoldmail", 0, 0, 0o755),
                ("/var/lib/inkfoldmail", 0, 0, 0o755),
                ("/run/inkfoldmail", 0, 0, 0o755),
                ("/run/inkfoldmail/spool-smtpd", 47_105, 47_101, 0o710),
                ("/run/inkfoldmail/keyd-smtpd", 47_104, 47_101, 0o710),
                ("/run/inkfoldmail/keyd-out", 47_104, 47_102, 0o710),
                ("/run/inkfoldmail/keyd-spool", 47_104, 47_105, 0o710),
                ("/run/inkfoldmail/auth-core", 47_202, 47_201, 0o710),
                ("/run/inkfoldmail/vault-health", 47_201, 47_201, 0o710),
                ("/var/spool/inkfoldmail", 47_105, 47_105, 0o700),
                ("/data", 47_201, 47_201, 0o711),
                ("/data/auth", 47_202, 47_202, 0o700),
                ("/data/accounts", 47_201, 47_201, 0o700),
                ("/data/snapshots", 47_201, 47_201, 0o700),
            ] {
                let found = fs::symlink_metadata(path)?;
                assert!(found.is_dir(), "{path}");
                let seen = (found.uid(), found.gid(), found.mode() & 0o7777);
                assert_eq!(seen, (owner, group, mode), "{path}");
            }
            Ok(())
        })
        .unwrap();
        nothing_is_left();
    }

    #[test]
    #[ignore = "root, on a machine that is thrown away"]
    fn programs_start_in_order_and_answer_and_nothing_is_left() {
        let folder = StandIns::new("serve");
        let mut processes = Vec::new();
        in_an_install(|install| {
            let key = pkcs8(&install.keys.vault_link);
            let list = [
                ("vault-core", vec![key]),
                ("vault-auth", vec![]),
                ("edge-gate", vec![]),
                ("edge-public", vec![]),
                ("edge-smtpd", vec![]),
                ("edge-spool", vec![]),
                ("edge-keyd", vec![]),
            ];
            let started = install.start_all(&folder, &list, answers, LIMIT)?;
            println!("{started:?}");
            // B3.2.
            let order = [
                "edge-keyd",
                "edge-spool",
                "edge-smtpd",
                "edge-public",
                "edge-gate",
                "vault-auth",
                "vault-core",
            ];
            assert_eq!(
                started.iter().map(|(name, _)| *name).collect::<Vec<_>>(),
                order
            );
            processes.extend(started.iter().map(|(_, process)| *process));
            assert!(processes.iter().all(|process| lives(*process)));
            assert!(
                install.start(&folder, "edge-spool", &[]).is_err(),
                "it runs"
            );

            // As after a crash: its dead socket is still there.
            assert_eq!(install.kill("edge-spool")?.signal(), Some(9));
            assert!(!answers("edge-spool"));
            processes.push(install.start(&folder, "edge-spool", &[])?);
            install.ready("edge-spool", || answers("edge-spool"), LIMIT)?;
            assert_eq!(
                install
                    .log("edge-spool")?
                    .matches("stand-in, process")
                    .count(),
                2
            );
            Ok(())
        })
        .unwrap();
        assert!(!processes.iter().any(|process| lives(*process)));
        drop(folder);
        nothing_is_left();
    }

    #[test]
    #[ignore = "root, on a machine that is thrown away"]
    fn a_program_that_is_not_ready_or_ends_alone_is_a_failure() {
        let folder = StandIns::new("configuration");
        in_an_install(|install| {
            install.start(&folder, "edge-gate", &[])?;
            let ended = install.ready("edge-gate", || false, LIMIT).unwrap_err();
            assert!(
                ended.to_string().contains("ended and was not ready"),
                "{ended}"
            );
            install.kill("edge-gate").map(drop)
        })
        .unwrap();
        drop(folder);

        let folder = StandIns::new("serve");
        in_an_install(|install| {
            install.start(&folder, "edge-gate", &[])?;
            let short = Duration::from_millis(50);
            let late = install.ready("edge-gate", || false, short).unwrap_err();
            assert_eq!(late.kind(), ErrorKind::TimedOut);
            Ok(())
        })
        .unwrap();

        // More than once: how far its other threads are is different each time. Every round has to fail.
        for _ in 0..20 {
            let alone = in_an_install(|install| {
                let process = install.start(&folder, "edge-gate", &[])?;
                install.ready("edge-gate", || answers("edge-gate"), LIMIT)?;
                let killed = Command::new("kill")
                    .args(["-9", &process.to_string()])
                    .status()?;
                assert!(killed.success());
                // Its main thread has ended. Others may not have, and nobody has asked for its end yet.
                let stat = format!("/proc/{process}/stat");
                let since = Instant::now();
                while !fs::read_to_string(&stat)?.contains(") Z ") {
                    assert!(since.elapsed() < LIMIT, "it does not end");
                    thread::sleep(Duration::from_millis(1));
                }
                Ok(())
            });
            assert!(alone.unwrap_err().to_string().contains("ended alone"));
        }
        drop(folder);
        nothing_is_left();
    }

    /// The failing test is a run of its own, so that what it prints can be read here.
    #[test]
    #[ignore = "root, on a machine that is thrown away"]
    fn a_test_that_panics_ends_its_programs_and_shows_their_logs() {
        let run = again("a_harness_that_panics").output().unwrap();
        assert!(!run.status.success());
        let said = said(&run);
        assert!(said.contains("this panic is meant"), "{said}");
        assert!(said.contains("--- the log of edge-gate"), "{said}");
        let (_, after) = said.split_once("edge-gate: stand-in, process ").unwrap();
        let process = after.split_whitespace().next().unwrap().parse().unwrap();
        assert!(!lives(process), "{said}");
        nothing_is_left();
    }

    #[test]
    #[ignore = "started by the test above and the one below"]
    fn a_harness_that_panics() {
        let folder = StandIns::new("serve");
        in_an_install(|install| {
            install.start(&folder, "edge-gate", &[])?;
            install.ready("edge-gate", || answers("edge-gate"), LIMIT)?;
            panic!("this panic is meant");
        })
        .unwrap();
    }

    #[test]
    #[ignore = "root, on a machine that is thrown away"]
    fn without_the_variable_or_on_a_used_machine_nothing_is_touched() {
        nothing_is_left();
        let run = again("a_harness_that_panics")
            .env_remove(THROWAWAY)
            .output()
            .unwrap();
        assert!(!run.status.success());
        let said = said(&run);
        assert!(
            said.contains(THROWAWAY) && !said.contains("is meant"),
            "{said}"
        );
        nothing_is_left();

        for place in PLACES {
            fs::create_dir(place).unwrap();
            let kept = Path::new(place).join("kept");
            fs::write(&kept, "mail").unwrap();
            let before = touched();
            let refused = in_an_install(|_| panic!("it must not come so far")).unwrap_err();
            assert_eq!(refused.kind(), ErrorKind::AlreadyExists);
            assert_eq!(touched(), before);
            // This test made it.
            fs::remove_file(kept).unwrap();
            fs::remove_dir(place).unwrap();
        }
        nothing_is_left();
    }

    #[test]
    #[ignore = "root, on a machine that is thrown away"]
    fn inv_7_a_planted_text_in_a_log_fails_the_test() {
        let folder = StandIns::new("leak");
        let leaked = in_an_install(|install| {
            install.start(&folder, "edge-smtpd", &[])?;
            assert!(install.ended("edge-smtpd", LIMIT)?.success());
            Ok(())
        });
        let why = leaked.unwrap_err().to_string();
        assert_eq!(why, "INV-7: the postmaster is in the log of edge-smtpd");

        drop(folder);

        // One that the test plants itself. The stand-in writes this line in every install.
        let folder = StandIns::new("serve");
        let leaked = in_an_install(|install| {
            assert!(install.plant("nothing", b"").is_err());
            install.plant("the subject", b"stand-in, process")?;
            install.start(&folder, "edge-gate", &[])?;
            install.ready("edge-gate", || answers("edge-gate"), LIMIT)
        });
        let why = leaked.unwrap_err().to_string();
        assert_eq!(why, "INV-7: the subject is in the log of edge-gate");
        drop(folder);
        nothing_is_left();
    }

    /// Each user makes its own, with the `create` of the library, so owner and mode of the folders are tried too.
    #[test]
    #[ignore = "root, on a machine that is thrown away"]
    fn the_databases_are_made_and_opened_by_their_owners() {
        let folder = StandIns::new("databases");
        in_an_install(|install| {
            for name in ["vault-auth", "vault-core"] {
                install.start(&folder, name, &[])?;
                assert!(
                    install.ended(name, LIMIT)?.success(),
                    "{}",
                    install.log(name)?
                );
            }
            for (file, user) in [("system.db", 47_201), ("auth/auth.db", 47_202)] {
                assert_eq!(fs::metadata(Path::new(DATA).join(file))?.uid(), user);
            }
            Ok(())
        })
        .unwrap();
        drop(folder);
        nothing_is_left();
    }

    /// A program of `main`, from the folder of the step. **It starts nothing:** no daemon of `main` reads a configuration
    /// yet, and this one has nothing to serve. That is its right case in the card, too.
    #[test]
    #[ignore = "root, on a machine that is thrown away"]
    fn a_built_program_runs_from_the_folder_of_the_step() {
        let folder = PathBuf::from(env::var_os(BUILT).expect("the step sets it"));
        in_an_install(|install| {
            install.start(&folder, "edge-public", &[])?;
            assert_eq!(install.ended("edge-public", LIMIT)?.code(), Some(1));
            let log = install.log("edge-public")?;
            println!("{log}");
            assert!(
                log.contains("edge-public: refusing to start: this version has nothing to serve")
            );
            Ok(())
        })
        .unwrap();
        nothing_is_left();
    }

    // ---- The stand-ins.

    /// A folder with a program for each name. Each is this test program again, and does what `role` says. It goes with
    /// this value.
    struct StandIns(PathBuf);

    impl StandIns {
        fn new(role: &str) -> Self {
            let name = format!("{STAND_INS}{role}-{}", process::id());
            let folder = Self(env::temp_dir().join(name));
            fs::create_dir(&folder.0).unwrap();
            let exe = env::current_exe().unwrap();
            for (name, _) in PROGRAMS {
                let path = folder.join(name);
                // The two last words are for `stand_in`: no test has such a name.
                let text = format!(
                    "#!/bin/sh\nexec {} --ignored --exact tests::stand_in --nocapture {role} {name}\n",
                    exe.display()
                );
                fs::write(&path, text).unwrap();
                fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
            }
            fs::set_permissions(&folder.0, fs::Permissions::from_mode(0o755)).unwrap();
            folder
        }
    }

    impl Deref for StandIns {
        type Target = Path;

        fn deref(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for StandIns {
        fn drop(&mut self) {
            // `nothing_is_left` sees a folder that stayed.
            fs::remove_dir_all(&self.0).ok();
        }
    }

    #[test]
    #[ignore = "started by the harness, under the user of a program"]
    fn stand_in() {
        let words: Vec<String> = env::args().collect();
        let [.., role, name] = &words[..] else {
            panic!("no role");
        };
        if role == "databases" {
            return databases(name);
        }
        let program = program(name);
        if let Err(error) = installed(program, takes(program)) {
            eprintln!("{name}: refusing to start: {}", error.line());
            process::exit(1);
        }
        match &**role {
            "configuration" => {}
            "leak" => {
                let postmaster = installed(program, |c| Ok(c.edge()?.postmaster.clone()));
                eprintln!("mail for {}", postmaster.unwrap());
            }
            "serve" => serve(name),
            _ => panic!("no such role: {role}"),
        }
    }

    /// Looks at what the harness gave it, and answers on its sockets until it is ended.
    fn serve(name: &str) {
        let user = PROGRAMS.iter().find(|(known, _)| known == &name).unwrap().1;
        let status = fs::read_to_string("/proc/self/status").unwrap();
        let ids = |field| {
            let line = status.lines().find_map(|line| line.strip_prefix(field));
            line.unwrap()
                .split_whitespace()
                .map(|id| id.parse().unwrap())
                .collect::<Vec<u32>>()
        };
        assert_eq!((ids("Uid:"), ids("Gid:")), (vec![user; 4], vec![user; 4]));
        // Root's other groups are gone.
        assert!(ids("Groups:").iter().all(|group| *group == user));
        assert!(env::vars_os().all(|(name, _)| !name.to_string_lossy().starts_with("T31A1")));

        // It comes back only because the harness closes it.
        let mut input = Vec::new();
        io::stdin().read_to_end(&mut input).unwrap();
        if name == "vault-core" {
            let shown = installed(Program::VaultCore, |c| {
                Ok(c.link()?.vault_certificate.clone())
            });
            let seed = input.last_chunk().unwrap();
            assert_eq!(input[..4], [0, 0, 0, 48]);
            let public = SigningKey::from_bytes(seed).verifying_key();
            assert!(contains(&shown.unwrap(), public.as_bytes()));
        } else {
            assert_eq!(input, [] as [u8; 0]);
        }

        eprintln!("{name}: stand-in, process {}", process::id());
        for socket in sockets(name) {
            if socket.starts_with('/') {
                fs::remove_file(&socket).ok();
                let listener = UnixListener::bind(&socket).unwrap();
                thread::spawn(move || greet(listener.incoming()));
            } else {
                let listener = net::TcpListener::bind(&socket).unwrap();
                thread::spawn(move || greet(listener.incoming()));
            }
        }
        loop {
            thread::park();
        }
    }

    fn greet<S: Write>(callers: impl Iterator<Item = io::Result<S>>) {
        for mut caller in callers.flatten() {
            caller.write_all(b"ready").ok();
        }
    }

    fn databases(name: &str) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let [system, auth] = ["system.db", "auth/auth.db"].map(|file| Path::new(DATA).join(file));
        if name == "vault-auth" {
            AuthDb::create(&auth, now).unwrap();
            let rules = Rules {
                access_seconds: 900,
                refresh_seconds: 86_400,
                late_seconds: 120,
                max_access: 4,
            };
            assert!(AuthDb::open(&auth, rules, now).is_ok());
            // The folder is `vault-core`'s.
            let refused = fs::write(&system, "").unwrap_err();
            assert_eq!(refused.kind(), ErrorKind::PermissionDenied);
        } else {
            drop(SystemDb::create(&system, i64::try_from(now).unwrap()).unwrap());
            assert!(SystemDb::open(&system).is_ok());
            assert_eq!(
                fs::read(&auth).unwrap_err().kind(),
                ErrorKind::PermissionDenied
            );
        }
    }

    // ---- What the tests share.

    fn program(name: &str) -> Program {
        match name {
            "edge-smtpd" => Program::EdgeSmtpd,
            "edge-out" => Program::EdgeOut,
            "edge-keyd" => Program::EdgeKeyd,
            "edge-spool" => Program::EdgeSpool,
            "edge-public" => Program::EdgePublic,
            "edge-gate" => Program::EdgeGate,
            "vault-core" => Program::VaultCore,
            "vault-auth" => Program::VaultAuth,
            "inkfoldmail-admin" => Program::InkfoldmailAdmin,
            _ => panic!("no program: {name}"),
        }
    }

    /// The fields that SCR-033's working list gives to each program.
    fn takes(program: Program) -> fn(&Verified) -> Result<(), Error> {
        match program {
            Program::EdgeSmtpd => |c| c.accounts().and(c.edge().and(c.vault()).map(drop)),
            Program::EdgeOut | Program::InkfoldmailAdmin => |c| c.edge().map(drop),
            Program::EdgeKeyd => |c| c.edge().and(c.dkim()).map(drop),
            Program::EdgeSpool => |c| c.edge().and(c.vault()).and(c.link()).map(drop),
            Program::EdgePublic => |c| c.access().and(c.public().map(drop)),
            Program::EdgeGate => |c| c.access().and(c.client()).and(c.public()).map(drop),
            Program::VaultCore => |c| {
                c.accounts()
                    .and(c.access())
                    .and(c.vault())
                    .and(c.link())
                    .and(c.client())
                    .map(drop)
            },
            Program::VaultAuth => |_| Ok(()),
        }
    }

    /// Where the stand-in of a program listens: the sockets of SCR-059 and SCR-064, or the port of the configuration.
    fn sockets(name: &str) -> Vec<String> {
        let own: &[&str] = match name {
            "edge-keyd" => &["keyd-smtpd", "keyd-out", "keyd-spool"],
            "edge-spool" => &["spool-smtpd"],
            "vault-auth" => &["auth-core"],
            "vault-core" => &["vault-health"],
            "edge-smtpd" => return vec!["127.0.0.1:2525".into()],
            "edge-gate" => return vec!["127.0.0.1:8443".into()],
            "edge-public" => return vec!["127.0.0.1:8080".into()],
            _ => &[],
        };
        own.iter()
            .map(|folder| format!("{RUN}/{folder}/socket"))
            .collect()
    }

    /// Whether every socket of the stand-in answers, and within a second: the harness puts no limit on a question.
    fn answers(name: &str) -> bool {
        let (say, answer) = mpsc::channel();
        let name = name.to_owned();
        thread::spawn(move || say.send(all_answer(&name)).ok());
        answer.recv_timeout(Duration::from_secs(1)) == Ok(true)
    }

    fn all_answer(name: &str) -> bool {
        fn greeted(stream: io::Result<impl Read>) -> bool {
            let mut said = Vec::new();
            stream.is_ok_and(|mut stream| stream.read_to_end(&mut said).is_ok()) && said == b"ready"
        }
        sockets(name).iter().all(|socket| {
            if socket.starts_with('/') {
                greeted(UnixStream::connect(socket))
            } else {
                greeted(TcpStream::connect(socket))
            }
        })
    }

    /// With `file` in place the program ends with a failure code and the line of `error`, and nothing in the places of
    /// the install has changed: no mark, socket, database or file of the spool.
    fn refuses(
        install: &mut Install,
        folder: &Path,
        name: &str,
        file: &[u8],
        error: Error,
    ) -> io::Result<()> {
        install.place(file)?;
        let before = touched();
        let lines = install.log(name).unwrap_or_default().len();
        install.start(folder, name, &[])?;
        let status = install.ended(name, LIMIT)?;
        let log = install.log(name)?;
        assert_eq!(status.code(), Some(1), "{log}");
        let line = format!("{name}: refusing to start: {}\n", error.line());
        assert!(log[lines..].contains(&line), "{error:?}: {log}");
        assert_eq!(touched(), before, "{name}, {error:?}");
        Ok(())
    }

    /// Everything below the places of an install, with what changes when somebody writes to it.
    fn touched() -> BTreeMap<PathBuf, [i64; 6]> {
        fn look(path: &Path, seen: &mut BTreeMap<PathBuf, [i64; 6]>) {
            let Ok(found) = fs::symlink_metadata(path) else {
                return;
            };
            let what = [
                i64::from(found.mode()),
                i64::from(found.uid()),
                i64::from(found.gid()),
                i64::try_from(found.ino()).unwrap(),
                found.ctime(),
                found.ctime_nsec(),
            ];
            seen.insert(path.into(), what);
            if found.is_dir() {
                for entry in fs::read_dir(path).unwrap() {
                    look(&entry.unwrap().path(), seen);
                }
            }
        }
        let mut seen = BTreeMap::new();
        for place in PLACES {
            look(Path::new(place), &mut seen);
        }
        seen
    }

    /// None of the five places, and neither logs nor stand-ins among the temporary files.
    fn nothing_is_left() {
        assert_eq!(touched(), BTreeMap::new());
        for entry in fs::read_dir(env::temp_dir()).unwrap() {
            let name = entry.unwrap().file_name();
            let name = name.to_string_lossy();
            assert!(
                !name.starts_with(STAND_INS) && !name.starts_with(LOGS),
                "{name}"
            );
        }
    }

    fn lives(process: u32) -> bool {
        Path::new("/proc").join(process.to_string()).exists()
    }

    /// This program again, for one ignored test, and killed after a minute (`timeout` of coreutils).
    fn again(test: &str) -> Command {
        let mut command = Command::new("timeout");
        command
            .args(["--signal=KILL", "60"])
            .arg(env::current_exe().unwrap())
            .args(["--ignored", "--exact", "--nocapture"])
            .arg(format!("tests::{test}"));
        command
    }

    fn said(run: &Output) -> String {
        [&run.stdout[..], &run.stderr]
            .map(String::from_utf8_lossy)
            .concat()
    }

    fn hex(bytes: &[u8]) -> String {
        let digits = bytes.iter().map(|byte| format!("{byte:02x}"));
        digits.collect()
    }
}
