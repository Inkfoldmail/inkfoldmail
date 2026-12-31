#![forbid(unsafe_code)]
#![cfg(unix)]
//! The test install (card T31a1). What is ignored runs in the `musl` job of CI only, each test by its name in a run of its
//! own, as root on a machine that is thrown away: it makes and removes `/etc/inkfoldmail`, `/data` and four more.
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
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output, Stdio};
    use std::sync::mpsc;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
    use std::{env, fs, net, process, thread};

    use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
    use inkfold_authsvc::database::AuthDb;
    use inkfold_authsvc::tokens::Rules;
    use inkfold_config::{Error, Program, TEST_MARKER, Verified, installed, load};
    use inkfold_tenancy::system::SystemDb;
    use inkfold_testkit::install::{
        CLIENT_KEY, DATA, DisposableKeys, Install, LOGINS, LOGS, PLACES, PROGRAMS, RUN, THROWAWAY,
        contains, in_an_install, items, mark, mark_of, pkcs8, signed,
    };

    /// The folder of the programs that the step of CI has built.
    const BUILT: &str = "T31A1_PROGRAMS";
    const LIMIT: Duration = Duration::from_secs(20);
    /// How the folders of the stand-ins begin, in the system's folder for temporary files.
    const STAND_INS: &str = "inkfold-stand-ins-";
    /// The socket of `edge-keyd` for `edge-smtpd`.
    const KEYD_SOCKET: &str = "/run/inkfoldmail/keyd-smtpd/socket";
    /// The user and group of `edge-smtpd`.
    const SMTPD: u32 = 47_101;
    /// The hash that is asked to be signed.
    const HASH: [u8; 32] = [0x5a; 32];
    /// The three keys of `edge-keyd` that the configuration has no certificate of.
    const PORT_25: &str = "the key of port 25";
    const DKIM_ED25519: &str = "the Ed25519 key of DKIM";
    const DKIM_RSA: &str = "the RSA key of DKIM";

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

    /// Written from SCR-059 (S1 and S2), SCR-064, SCR-102, SCR-104, SCR-004 (K5) and the rulings in `plan/status/T31a1.md`, and not from the code.
    #[test]
    #[ignore = "root, on a machine that is thrown away"]
    fn each_folder_has_the_owner_the_group_and_the_mode_of_the_texts() {
        in_an_install(|install| {
            for (path, owner, group, mode) in [
                ("/etc/inkfoldmail", 0, 0, 0o755),
                ("/var/lib/inkfoldmail", 0, 0, 0o755),
                ("/run/inkfoldmail", 0, 0, 0o755),
                ("/var/lib/inkfoldmail/routes", 47_105, 47_101, 0o710),
                ("/var/lib/inkfoldmail/keys", 47_105, 47_101, 0o710),
                ("/run/inkfoldmail/spool-smtpd", 47_105, 47_101, 0o710),
                ("/run/inkfoldmail/keyd-smtpd", 47_104, 47_101, 0o710),
                ("/run/inkfoldmail/keyd-out", 47_104, 47_102, 0o710),
                ("/run/inkfoldmail/keyd-spool", 47_104, 47_105, 0o710),
                ("/run/inkfoldmail/auth-core", 47_202, 47_201, 0o710),
                ("/run/inkfoldmail/vault-health", 47_201, 47_201, 0o710),
                ("/var/spool/inkfoldmail", 47_105, 47_105, 0o700),
                ("/data", 47_201, 47_201, 0o755),
                ("/auth", 47_202, 47_202, 0o700),
                ("/data/accounts", 47_201, 47_201, 0o700),
                ("/data/snapshots", 47_201, 47_201, 0o700),
            ] {
                let found = fs::symlink_metadata(path)?;
                assert!(found.is_dir(), "{path}");
                let seen = (found.uid(), found.gid(), found.mode() & 0o7777);
                assert_eq!(seen, (owner, group, mode), "{path}");
            }

            let old = fs::symlink_metadata("/data/auth").unwrap_err();
            assert_eq!(old.kind(), ErrorKind::NotFound);

            // A link where a mark lies, in a folder that is the program's: it is replaced, and not written through.
            let target = Path::new("/etc/inkfoldmail/target");
            fs::write(target, "kept")?;
            fs::set_permissions(target, fs::Permissions::from_mode(0o644))?;
            let path = mark_of("edge-keyd");
            fs::remove_file(&path)?;
            std::os::unix::fs::symlink(target, &path)?;
            install.set_mark("edge-keyd", b"new")?;
            assert_eq!(fs::read(target)?, b"kept");
            let left = fs::metadata(target)?;
            assert_eq!((left.uid(), left.mode() & 0o7777), (0, 0o644));
            let found = fs::symlink_metadata(&path)?;
            assert!(found.is_file());
            assert_eq!((found.uid(), found.mode() & 0o7777), (47_104, 0o600));
            assert_eq!(fs::read(&path)?, b"new");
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
                ("vault-core", vec![key, CLIENT_KEY.to_vec()]),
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
            for (file, user) in [
                (Path::new(DATA).join("system.db"), 47_201),
                (Path::new(LOGINS).join("auth.db"), 47_202),
            ] {
                assert_eq!(fs::metadata(file)?.uid(), user);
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

    // ---- The first two real daemons (card T31a1b), from the folder of the step.

    /// Stage 1 with the real `edge-keyd`. In the right case it runs and signs.
    #[test]
    #[ignore = "root, on a machine that is thrown away"]
    fn inv_8_edge_keyd_takes_the_right_files_and_refuses_the_five_others() {
        let folder = built();
        in_an_install(|install| {
            let keys = keyd_keys(install)?;
            let [first, right] = [1, 2].map(|v| install.keys.configuration(v, install.id));
            refuses_the_others(install, &folder, "edge-keyd")?;

            install.start(&folder, "edge-keyd", &keys.input)?;
            install.ready("edge-keyd", || signs(&keys.port_25), LIMIT)?;
            assert_eq!(fs::read(mark_of("edge-keyd"))?, mark(2, &right));
            install.kill("edge-keyd")?;

            refuses_alone(install, &folder, "edge-keyd", &first, Error::Older)
        })
        .unwrap();
        nothing_is_left();
    }

    /// Stage 1 with the real `edge-smtpd`. In the right case it ends at the Directory, which it cannot read yet.
    #[test]
    #[ignore = "root, on a machine that is thrown away"]
    fn inv_8_edge_smtpd_takes_the_right_files_and_refuses_the_five_others() {
        let folder = built();
        in_an_install(|install| {
            let [first, right] = [1, 2].map(|v| install.keys.configuration(v, install.id));
            refuses_the_others(install, &folder, "edge-smtpd")?;

            let before = install.log("edge-smtpd")?.len();
            install.start(&folder, "edge-smtpd", &[])?;
            let status = install.ended("edge-smtpd", LIMIT)?;
            let log = install.log("edge-smtpd")?.split_off(before);
            println!("{log}");
            assert_eq!(status.code(), Some(1), "{log}");
            for part in [
                TEST_MARKER.expect("built with inkfold-config/test-install"),
                " message=\"landlock ",
                " message=\"no Directory, not listening\"",
            ] {
                assert!(log.contains(part), "{part}: {log}");
            }
            assert_eq!(fs::read(mark_of("edge-smtpd"))?, mark(2, &right));
            // The port of the configuration is free.
            drop(net::TcpListener::bind("127.0.0.1:2525")?);

            refuses_alone(install, &folder, "edge-smtpd", &first, Error::Older)
        })
        .unwrap();
        nothing_is_left();
    }

    #[test]
    #[ignore = "root, on a machine that is thrown away"]
    fn edge_keyd_signs_in_the_install() {
        let folder = built();
        in_an_install(|install| {
            let keys = keyd_keys(install)?;
            let link = install.keys.edge_link.verifying_key();
            let list = [("edge-keyd", keys.input)];
            // The second time over the dead sockets of the first.
            for _ in 0..2 {
                install.start_all(&folder, &list, |_| signs(&keys.port_25), LIMIT)?;
                let answer = ask_keyd().expect("an answer");
                assert!(good(&keys.port_25, &answer));
                assert!(!good(&link, &answer));
                assert_eq!(install.kill("edge-keyd")?.signal(), Some(9));
            }
            Ok(())
        })
        .unwrap();
        nothing_is_left();
    }

    #[test]
    #[ignore = "root, on a machine that is thrown away"]
    fn edge_keyd_refuses_keys_that_are_not_the_installs() {
        let folder = built();
        in_an_install(|install| {
            let keys = keyd_keys(install)?;
            let mut other_link = keys.input.clone();
            let other = DisposableKeys::random()?.edge_link;
            // It is refused, and may be in no log either.
            install.plant("another key of the link", other.as_bytes())?;
            install.plant("another key of the link", hex(other.as_bytes()).as_bytes())?;
            other_link[1] = pkcs8(&other);
            let three = keys.input[..3].to_vec();
            for (input, line) in [
                (
                    other_link,
                    "the key of the link is not that of the configured certificate",
                ),
                (
                    three,
                    "not as many keys on standard input as the configuration needs",
                ),
            ] {
                let before = install.log("edge-keyd").unwrap_or_default().len();
                install.start(&folder, "edge-keyd", &input)?;
                let ended = install
                    .ready("edge-keyd", || signs(&keys.port_25), LIMIT)
                    .unwrap_err();
                assert!(
                    ended.to_string().contains("ended and was not ready"),
                    "{ended}"
                );
                let status = install.ended("edge-keyd", LIMIT)?;
                let log = install.log("edge-keyd")?.split_off(before);
                assert_eq!(status.code(), Some(1), "{log}");
                let line = format!(" message=\"refusing to start: {line}\"");
                assert!(log.contains(&line), "{log}");
                for directory in ["keyd-smtpd", "keyd-out", "keyd-spool"] {
                    let socket = Path::new(RUN).join(directory).join("socket");
                    assert!(!socket.exists(), "{directory}");
                }
            }
            Ok(())
        })
        .unwrap();
        nothing_is_left();
    }

    /// Two stand-ins: the one that answers is first in B3.2's order, and the other ends with 0 when it is gone.
    #[test]
    #[ignore = "root, on a machine that is thrown away"]
    fn a_program_that_ends_when_its_peer_is_gone_does_not_fail_the_way_down() {
        let folder = StandIns::new("peer");
        for _ in 0..20 {
            in_an_install(|install| {
                install.start(&folder, "edge-keyd", &[])?;
                let open = || {
                    let found = fs::metadata(KEYD_SOCKET);
                    found.is_ok_and(|socket| socket.mode() & 0o777 == 0o666)
                };
                install.ready("edge-keyd", open, LIMIT)?;
                install.start(&folder, "edge-smtpd", &[])?;
                install.ready("edge-smtpd", || answers("edge-smtpd"), LIMIT)
            })
            .unwrap();
        }
        drop(folder);
        nothing_is_left();
    }

    #[test]
    #[ignore = "root, on a machine that is thrown away"]
    fn inv_7_no_key_of_edge_keyd_is_in_a_log() {
        // Where the key is on standard input.
        for (item, what) in [(0, PORT_25), (2, DKIM_ED25519), (3, DKIM_RSA)] {
            for form in ["raw", "hex"] {
                let folder = StandIns::new(&format!("key-{item}-{form}"));
                let leaked = in_an_install(|install| {
                    let keys = keyd_keys(install)?;
                    install.start(&folder, "edge-keyd", &keys.input)?;
                    assert!(install.ended("edge-keyd", LIMIT)?.success());
                    Ok(())
                });
                let why = leaked.unwrap_err().to_string();
                assert_eq!(why, format!("INV-7: {what} is in the log of edge-keyd"));
            }
        }
        nothing_is_left();
    }

    /// Run by the harness's test program itself, so that the caller has the user that the socket is for.
    #[test]
    #[ignore = "started by the tests of edge-keyd, under the user of edge-smtpd"]
    fn asks_edge_keyd() {
        if let Ok(answer) = sign_tls() {
            println!("answer {}", hex(&answer));
        }
    }

    // ---- What the tests of the real daemons share.

    fn built() -> PathBuf {
        PathBuf::from(env::var_os(BUILT).expect("the step sets it"))
    }

    /// The first five cases but the last: unsigned, another install's, older than the mark and no mark, each with one
    /// line. Leaves the right file in place with the mark of the version before it.
    fn refuses_the_others(install: &mut Install, folder: &Path, name: &str) -> io::Result<()> {
        let id = install.id;
        let [first, right, newer] = [1, 2, 3].map(|v| install.keys.configuration(v, id));
        let mut unsigned = right.clone();
        unsigned[0] ^= 1;
        let mut other = id;
        other[15] ^= 1;
        let others = install.keys.configuration(2, other);

        refuses_alone(install, folder, name, &unsigned, Error::Signature)?;
        refuses_alone(install, folder, name, &others, Error::Install)?;
        install.set_mark(name, &mark(3, &newer))?;
        refuses_alone(install, folder, name, &right, Error::Older)?;
        fs::remove_file(mark_of(name))?;
        refuses_alone(install, folder, name, &right, Error::Files)?;

        install.set_mark(name, &mark(1, &first))?;
        install.place(&right)
    }

    /// [`refuses`], and the program wrote nothing but that line.
    fn refuses_alone(
        install: &mut Install,
        folder: &Path,
        name: &str,
        file: &[u8],
        error: Error,
    ) -> io::Result<()> {
        let before = install.log(name).unwrap_or_default().len();
        refuses(install, folder, name, file, error)?;
        let line = format!("{name}: refusing to start: {}\n", error.line());
        assert_eq!(install.log(name)?.split_off(before), line, "{error:?}");
        Ok(())
    }

    struct KeydKeys {
        port_25: VerifyingKey,
        /// The four items of standard input, in the order of SCR-074.
        input: Vec<Vec<u8>>,
    }

    /// New keys for `edge-keyd`, planted for the search of the logs. The link's is the install's.
    fn keyd_keys(install: &mut Install) -> io::Result<KeydKeys> {
        // Two more new Ed25519 keys. What the fields are called means nothing here.
        let more = DisposableKeys::random()?;
        let rsa = rsa_key()?;
        for (what, secret) in [
            (PORT_25, &more.owner.as_bytes()[..]),
            (DKIM_ED25519, &more.directory.as_bytes()[..]),
            (DKIM_RSA, &rsa[..]),
        ] {
            install.plant(what, secret)?;
            install.plant(what, hex(secret).as_bytes())?;
        }
        Ok(KeydKeys {
            port_25: more.owner.verifying_key(),
            input: vec![
                pkcs8(&more.owner),
                pkcs8(&install.keys.edge_link),
                pkcs8(&more.directory),
                rsa,
            ],
        })
    }

    /// From the runner's `openssl`: no crate that the testkit may use makes an RSA key (card T31a1b, H-1). The second
    /// call makes it PKCS #8 in DER whatever form the first one writes.
    fn rsa_key() -> io::Result<Vec<u8>> {
        let size = "rsa_keygen_bits:2048";
        let made = openssl(&["genpkey", "-algorithm", "RSA", "-pkeyopt", size], &[])?;
        openssl(&["pkcs8", "-topk8", "-nocrypt", "-outform", "DER"], &made)
    }

    /// What `openssl` writes. `input` is one key, which a pipe has room for.
    fn openssl(arguments: &[&str], input: &[u8]) -> io::Result<Vec<u8>> {
        let mut child = Command::new("openssl")
            .args(arguments)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(input)?;
        }
        let done = child.wait_with_output()?;
        if !done.status.success() || done.stdout.is_empty() {
            return Err(io::Error::other(format!("openssl: {}", done.status)));
        }
        Ok(done.stdout)
    }

    /// One `SignTls` to `edge-keyd` (SCR-051), and its 70 bytes.
    fn sign_tls() -> io::Result<[u8; 70]> {
        let mut socket = UnixStream::connect(KEYD_SOCKET)?;
        let limit = Some(Duration::from_secs(1));
        socket.set_read_timeout(limit)?;
        socket.set_write_timeout(limit)?;
        // The length, the kind, the scheme 0x0807 and the hash with its length.
        let head = b"\x00\x00\x00\x24\x11\x87\x10\x20";
        socket.write_all(&[&head[..], &HASH].concat())?;
        let mut answer = [0; 70];
        socket.read_exact(&mut answer)?;
        Ok(answer)
    }

    /// Asks from a run of this program under the user of `edge-smtpd`: a connection of root is closed without a byte.
    fn ask_keyd() -> Option<Vec<u8>> {
        let run = again("asks_edge_keyd")
            .uid(SMTPD)
            .gid(SMTPD)
            .output()
            .ok()?;
        let said = said(&run);
        let digits = said.split_once("answer ")?.1.split_whitespace().next()?;
        let pairs = digits.as_bytes().chunks(2);
        pairs
            .map(|two| u8::from_str_radix(str::from_utf8(two).ok()?, 16).ok())
            .collect()
    }

    /// Whether `answer` is a signature of TLS 1.3 over [`HASH`] with the private half of `key`.
    fn good(key: &VerifyingKey, answer: &[u8]) -> bool {
        let signed = [
            &[0x20; 64][..],
            b"TLS 1.3, server CertificateVerify\x00",
            &HASH,
        ]
        .concat();
        let signature = answer.strip_prefix(b"\x00\x00\x00\x42\x91\x40");
        signature
            .and_then(|bytes| Signature::from_slice(bytes).ok())
            .is_some_and(|signature| key.verify_strict(&signed, &signature).is_ok())
    }

    fn signs(key: &VerifyingKey) -> bool {
        ask_keyd().is_some_and(|answer| good(key, &answer))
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
            "peer" => peer(name),
            _ => match role
                .strip_prefix("key-")
                .and_then(|key| key.split_once('-'))
            {
                Some((item, form)) => leak_key(item.parse().unwrap(), form),
                None => panic!("no such role: {role}"),
            },
        }
    }

    /// `edge-keyd` holds every connection open. `edge-smtpd` connects to it, then listens on its port so that it can be
    /// asked whether it is ready, and ends with 0 when the connection closes.
    fn peer(name: &str) {
        if name == "edge-keyd" {
            fs::remove_file(KEYD_SOCKET).ok();
            let listener = UnixListener::bind(KEYD_SOCKET).unwrap();
            fs::set_permissions(KEYD_SOCKET, fs::Permissions::from_mode(0o666)).unwrap();
            let mut held = Vec::new();
            for mut caller in listener.incoming().flatten() {
                caller.write_all(b"r").ok();
                held.push(caller);
            }
        }
        let mut peer = UnixStream::connect(KEYD_SOCKET).unwrap();
        peer.read_exact(&mut [0]).unwrap();
        let listener = net::TcpListener::bind("127.0.0.1:2525").unwrap();
        thread::spawn(move || greet(listener.incoming()));
        peer.read_to_end(&mut Vec::new()).ok();
        process::exit(0);
    }

    /// Writes one of the keys of standard input to the log: an Ed25519 key as its seed, the RSA key whole.
    fn leak_key(item: usize, form: &str) {
        let mut input = Vec::new();
        io::stdin().read_to_end(&mut input).unwrap();
        let mut rest = &input[..];
        let mut key = rest;
        for _ in 0..=item {
            let (length, after) = rest.split_first_chunk().unwrap();
            let length = usize::try_from(u32::from_be_bytes(*length)).unwrap();
            (key, rest) = after.split_at(length);
        }
        if item != 3 {
            key = &key[key.len() - 32..];
        }
        let shown = match form {
            "raw" => key.to_vec(),
            _ => hex(key).into_bytes(),
        };
        io::stderr().write_all(&shown).unwrap();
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
            // The link's key, of 48 bytes, and then the key for clients (SCR-112).
            let (link, client) = input.split_at(52);
            assert_eq!(client, items(&[CLIENT_KEY.to_vec()]).unwrap());
            let seed = link.last_chunk().unwrap();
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
        let system = Path::new(DATA).join("system.db");
        let auth = Path::new(LOGINS).join("auth.db");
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

    /// None of the six places, and neither logs nor stand-ins among the temporary files.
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
