#![forbid(unsafe_code)]
//! The program itself, on the files of a host, under its real UID (card T15g4). Root starts the ignored ones in the
//! `musl` job of CI, each in a run of its own, because they share the paths of an install. They pass on Linux only.
//!
//! The vault is a thread of the test; `edge-keyd` and `edge-smtpd` are this test program once more, under their UIDs
//! ([`tests::the_other_side`]). Every key is disposable and made in the run.

/// A module, because `clippy.toml` lets only tests unwrap, and not the functions beside them.
#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::fs::{self, File, Permissions};
    use std::io::{ErrorKind, Read, Write};
    use std::net::{Ipv4Addr, Shutdown, TcpListener};
    use std::os::unix::fs::{MetadataExt, PermissionsExt, chown};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::os::unix::process::CommandExt;
    use std::path::Path;
    use std::process::{Child, Command, Stdio};
    use std::sync::Arc;
    use std::sync::mpsc;
    use std::thread;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use inkfold_config::{Error, TEST_MARKER};
    use inkfold_evp::{
        Budget, Deliver, Directory, EdgeToVault, KeydToSpool, LARGEST_FRAME, LinkSignature, PROTO,
        Pin, SpoolToKeyd, VaultToEdge, Welcome, vault_side,
    };
    use inkfold_signed::{directory, ed25519};
    use inkfold_testkit::install::{DisposableKeys, pkcs8, signed};
    use rustls::crypto::aws_lc_rs::default_provider;
    use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
    use rustls::sign::{CertifiedKey, SigningKey};
    use rustls::{ServerConnection, SignatureScheme, StreamOwned};
    use zeroize::Zeroizing;

    /// The users of the edge image (`plan/status/T15g2.md`).
    const SMTPD: u32 = 47_101;
    const KEYD: u32 = 47_104;
    const SPOOLER: u32 = 47_105;
    const OUT: u32 = 47_102;

    const ETC: &str = "/etc/inkfoldmail";
    const VAR: &str = "/var/lib/inkfoldmail";
    const DATA: &str = "/var/spool/inkfoldmail";
    const RUN: &str = "/run/inkfoldmail";
    const ROUTES: &str = "/var/lib/inkfoldmail/routes";
    const KEYS: &str = "/var/lib/inkfoldmail/keys";
    const SOCKETS: &str = "/run/inkfoldmail/spool-smtpd";
    const KEYD_DIR: &str = "/run/inkfoldmail/keyd-spool";
    const OUT_SOCKETS: &str = "/run/inkfoldmail/spool-out";
    /// The vault of `DisposableKeys::configuration`.
    const VAULT_PORT: u16 = 7443;

    const ROLE: &str = "T15G4_ROLE";
    const GUARD: Duration = Duration::from_secs(60);
    const STORED: [u8; 5] = [0, 0, 0, 1, 0xa1];
    /// `Refused`, with the reason that the spool has no room.
    const NO_ROOM: [u8; 6] = [0, 0, 0, 2, 0xaf, 1];
    const DELIVERY: [u8; 16] = [0xd0; 16];

    fn install_id() -> [u8; 16] {
        let mut id = [0xa5; 16];
        if TEST_MARKER.is_some() {
            id[..12].fill(0);
        }
        id
    }

    fn refusal(line: &str) -> String {
        format!("edge-spool: refusing to start: {line}\n")
    }

    /// Without root: this machine has no install.
    #[test]
    fn a_program_without_a_configuration_says_one_line() {
        let output = Command::new(env!("CARGO_BIN_EXE_edge-spool"))
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        let said = String::from_utf8(output.stderr).unwrap();
        assert_eq!(said, refusal(Error::Files.line()));
    }

    fn mode(path: impl AsRef<Path>, mode: u32) {
        fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
    }

    fn folder(path: &str, owner: u32, group: u32, bits: u32) {
        fs::create_dir(path).unwrap();
        chown(path, Some(owner), Some(group)).unwrap();
        mode(path, bits);
    }

    fn put(path: &str, content: &[u8]) {
        fs::write(path, content).unwrap();
        mode(path, 0o644);
    }

    /// The files of a host. Removed at the end.
    struct Host {
        keys: DisposableKeys,
    }

    const MARK: &str = "/var/lib/inkfoldmail/edge-spool/config-mark";

    impl Host {
        /// Fails where an install is, and then removes nothing.
        fn new() -> Self {
            for place in [ETC, VAR, DATA, RUN] {
                assert!(!Path::new(place).exists(), "{place} is there");
            }
            let host = Self {
                keys: DisposableKeys::random().unwrap(),
            };
            folder(ETC, 0, 0, 0o755);
            folder(VAR, 0, 0, 0o755);
            folder(&format!("{VAR}/edge-spool"), SPOOLER, SPOOLER, 0o700);
            folder(ROUTES, SPOOLER, SMTPD, 0o710);
            folder(KEYS, SPOOLER, SMTPD, 0o710);
            folder(DATA, SPOOLER, SPOOLER, 0o700);
            for part in ["tmp", "ready", "staging"] {
                folder(&format!("{DATA}/{part}"), SPOOLER, SPOOLER, 0o700);
            }
            folder(RUN, 0, 0, 0o755);
            folder(SOCKETS, SPOOLER, SMTPD, 0o710);
            folder(OUT_SOCKETS, SPOOLER, OUT, 0o710);
            folder(KEYD_DIR, KEYD, KEYD, 0o755);
            let id = install_id();
            put(
                &format!("{ETC}/owner-key"),
                host.keys.owner.verifying_key().as_bytes(),
            );
            put(&format!("{ETC}/install-id"), &id);
            Host::configure(&host.keys.configuration(7, id));
            let mark = [&6_u64.to_be_bytes()[..], &[0xee; 32]].concat();
            fs::write(MARK, mark).unwrap();
            chown(MARK, Some(SPOOLER), Some(SPOOLER)).unwrap();
            mode(MARK, 0o600);
            // Where each UID may run them.
            fs::copy(env!("CARGO_BIN_EXE_edge-spool"), format!("{ETC}/program")).unwrap();
            mode(format!("{ETC}/program"), 0o755);
            fs::copy(std::env::current_exe().unwrap(), format!("{ETC}/others")).unwrap();
            mode(format!("{ETC}/others"), 0o755);
            host
        }

        fn configure(file: &[u8]) {
            put(&format!("{ETC}/config"), file);
        }

        /// The text of the configuration, without its signature.
        fn text(&self) -> String {
            let file = self.keys.configuration(7, install_id());
            String::from_utf8(file[64..].to_vec()).unwrap()
        }
    }

    impl Drop for Host {
        fn drop(&mut self) {
            for place in [ETC, VAR, DATA, RUN] {
                fs::remove_dir_all(place).ok();
            }
        }
    }

    struct Running(Child);

    impl Drop for Running {
        fn drop(&mut self) {
            self.0.kill().ok();
            self.0.wait().ok();
        }
    }

    fn program() -> Command {
        let mut command = Command::new(format!("{ETC}/program"));
        command
            .uid(SPOOLER)
            .gid(SPOOLER)
            .stdin(Stdio::null())
            .stdout(Stdio::null());
        command
    }

    fn other(role: &str, uid: u32) -> Command {
        let mut command = Command::new(format!("{ETC}/others"));
        command
            .args(["tests::the_other_side", "--exact", "--nocapture"])
            .env(ROLE, role)
            .uid(uid)
            .gid(uid);
        command
    }

    fn until(what: &str, mut done: impl FnMut() -> bool) {
        let began = Instant::now();
        while !done() {
            assert!(began.elapsed() < GUARD, "{what} does not come");
            thread::sleep(Duration::from_millis(1));
        }
    }

    fn entries(path: &str) -> usize {
        fs::read_dir(path).unwrap().count()
    }

    /// The exit code and standard error of the program, which has to end by itself.
    fn ended() -> (Option<i32>, String) {
        let mut program = Running(program().stderr(Stdio::piped()).spawn().unwrap());
        let mut status = None;
        until("the end of the program", || {
            status = program.0.try_wait().unwrap();
            status.is_some()
        });
        let mut said = String::new();
        let mut stderr = program.0.stderr.take().unwrap();
        stderr.read_to_string(&mut said).unwrap();
        (status.unwrap().code(), said)
    }

    /// One line, a failure code, and nothing was touched (INV-8).
    fn refuses(host: &Host, vault: &TcpListener, line: &str) {
        let mark = fs::read(MARK).unwrap();
        let (code, said) = ended();
        assert_eq!(said, refusal(line));
        assert_eq!(code, Some(1), "{said}");
        assert_eq!(fs::read(MARK).unwrap(), mark, "{line}");
        for part in ["tmp", "ready", "staging"] {
            assert_eq!(entries(&format!("{DATA}/{part}")), 0, "{line}");
        }
        assert_eq!(entries(SOCKETS), 0, "{line}");
        let asked = vault.accept().map(drop).unwrap_err();
        assert_eq!(asked.kind(), ErrorKind::WouldBlock, "{line}");
        // For the next case.
        Host::configure(&host.keys.configuration(7, install_id()));
    }

    #[test]
    #[ignore = "needs root and Linux"]
    fn inv_8_a_refused_configuration_starts_nothing() {
        let host = Host::new();
        let vault = TcpListener::bind((Ipv4Addr::LOCALHOST, VAULT_PORT)).unwrap();
        vault.set_nonblocking(true).unwrap();

        fs::remove_file(format!("{ETC}/config")).unwrap();
        refuses(&host, &vault, Error::Files.line());

        let good = host.keys.configuration(7, install_id());
        Host::configure(&[&[0; 64], &good[64..]].concat());
        refuses(&host, &vault, Error::Signature.line());

        // Without a table: the text from one heading to the next is left out, and signed again.
        for (table, next) in [("[edge]", "[vault]"), ("[link]", "[client]")] {
            let text = host.text();
            let from = text.find(table).unwrap();
            let to = text.find(next).unwrap();
            let without = [&text[..from], &text[to..]].concat();
            Host::configure(&signed(&host.keys.owner, &without));
            refuses(&host, &vault, Error::Value.line());
        }
    }

    #[test]
    #[ignore = "needs root and Linux"]
    fn a_path_that_is_missing_is_a_refusal() {
        let _host = Host::new();
        for directory in [KEYD_DIR, ROUTES, KEYS] {
            fs::remove_dir(directory).unwrap();
            let (code, said) = ended();
            assert_eq!(
                said,
                refusal("a path of the sandbox is missing"),
                "{directory}"
            );
            assert_eq!(code, Some(1));
            assert_eq!(entries(SOCKETS), 0, "{directory}");
            fs::create_dir(directory).unwrap();
        }
    }

    /// The private key of `pkcs8`, for the provider of `rustls`.
    fn key(pkcs8: Vec<u8>) -> Arc<dyn SigningKey> {
        let key = PrivatePkcs8KeyDer::from(pkcs8);
        default_provider()
            .key_provider
            .load_private_key(key.into())
            .unwrap()
    }

    /// The certificate of the configuration's text behind `before`.
    fn certificate_of(text: &str, before: &str) -> CertificateDer<'static> {
        let hex = &text[text.find(before).unwrap() + before.len()..];
        let hex = &hex[..hex.find('"').unwrap()];
        let bytes = hex
            .as_bytes()
            .chunks(2)
            .map(|two| u8::from_str_radix(str::from_utf8(two).unwrap(), 16).unwrap());
        bytes.collect::<Vec<_>>().into()
    }

    /// The vault: sends queued Directories after `Welcome` and reports the delivery id of the first record.
    fn vault(host: &Host, frames: mpsc::Receiver<Zeroizing<Vec<u8>>>) -> mpsc::Receiver<[u8; 16]> {
        let text = host.text();
        let own = certificate_of(&text, "vault_certificate = \"");
        let edge = certificate_of(&text, "edge_certificates = [\"");
        let own = CertifiedKey::new(vec![own], key(pkcs8(&host.keys.vault_link)));
        let config = Arc::new(vault_side(vec![Pin::of(&edge).unwrap()], Arc::new(own)).unwrap());
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, VAULT_PORT)).unwrap();
        let (send, got) = mpsc::channel();
        thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            tcp.set_read_timeout(Some(GUARD)).unwrap();
            let connection = ServerConnection::new(config).unwrap();
            let mut tls = StreamOwned::new(connection, tcp);
            let mut hello = [0; 6];
            tls.read_exact(&mut hello).unwrap();
            let mut welcome = Vec::new();
            VaultToEdge::Welcome(Welcome { proto: PROTO })
                .write(&mut welcome)
                .unwrap();
            tls.write_all(&welcome).unwrap();
            tls.flush().unwrap();
            let mut arrived = Vec::new();
            let mut part = [0; 4096];
            let mut poll_frames = true;
            tls.sock
                .set_read_timeout(Some(Duration::from_millis(10)))
                .unwrap();
            tls.sock.set_write_timeout(Some(GUARD)).unwrap();
            loop {
                if poll_frames {
                    match frames.try_recv() {
                        Ok(signed) => {
                            let mut frame = Zeroizing::new(Vec::new());
                            VaultToEdge::Directory(Directory { signed: &signed })
                                .write(&mut frame)
                                .unwrap();
                            tls.write_all(&frame).unwrap();
                            tls.flush().unwrap();
                        }
                        Err(mpsc::TryRecvError::Empty) => {}
                        Err(mpsc::TryRecvError::Disconnected) => {
                            poll_frames = false;
                            tls.sock.set_read_timeout(Some(GUARD)).unwrap();
                        }
                    }
                }
                let read = EdgeToVault::read(&arrived, &mut Budget::new(LARGEST_FRAME)).unwrap();
                if let Some((frame, size)) = read {
                    if let EdgeToVault::Deliver(Deliver { delivery_id, .. }) = frame {
                        send.send(delivery_id).unwrap();
                        break;
                    }
                    arrived.drain(..size);
                    continue;
                }
                let count = match tls.read(&mut part) {
                    Err(error)
                        if poll_frames
                            && matches!(
                                error.kind(),
                                ErrorKind::WouldBlock | ErrorKind::TimedOut
                            ) =>
                    {
                        continue;
                    }
                    read => read.unwrap(),
                };
                assert_ne!(count, 0, "the edge has closed the link");
                arrived.extend(&part[..count]);
            }
            // The link stays up until the test ends.
            tls.sock.set_read_timeout(Some(GUARD)).unwrap();
            while tls.read(&mut part).is_ok_and(|count| count > 0) {}
        });
        got
    }

    /// `edge-keyd`: signs every `SignLink` with the edge's key, which it reads as PKCS#8 on standard input.
    fn keyd() {
        let mut pkcs8 = Vec::new();
        std::io::stdin().read_to_end(&mut pkcs8).unwrap();
        let key = key(pkcs8);
        let path = format!("{KEYD_DIR}/socket");
        let listener = UnixListener::bind(&path).unwrap();
        mode(&path, 0o666);
        'connections: for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut got = Vec::new();
            let mut part = [0; 256];
            let hash = loop {
                let mut budget = Budget::new(SpoolToKeyd::LARGEST_FRAME);
                if let Some((SpoolToKeyd::SignLink(asked), _)) =
                    SpoolToKeyd::read(&got, &mut budget).unwrap()
                {
                    break asked.transcript_hash.to_vec();
                }
                let count = stream.read(&mut part).unwrap();
                // An attempt that ended before it asked.
                if count == 0 {
                    continue 'connections;
                }
                got.extend(&part[..count]);
            };
            // RFC 8446, 4.4.3.
            let mut message = vec![0x20; 64];
            message.extend(b"TLS 1.3, client CertificateVerify\0");
            message.extend(hash);
            let signer = key.choose_scheme(&[SignatureScheme::ED25519]).unwrap();
            let signature = signer.sign(&message).unwrap();
            let (one, two) = signature.split_at(32);
            let signature = [one.try_into().unwrap(), two.try_into().unwrap()];
            let mut answer = Vec::new();
            KeydToSpool::LinkSignature(LinkSignature { signature })
                .write(&mut answer)
                .unwrap();
            stream.write_all(&answer).unwrap();
        }
    }

    /// `edge-smtpd`: hands over one message (the Part 3 example of SCR-051) and must hear `wanted`.
    fn caller(wanted: &[u8]) {
        let message = [
            &[0, 0, 0, 0x2f, 0x21][..],
            &DELIVERY,
            &[0xa0; 16],
            &[5, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5],
            &[0x84, 0x86, 0x88, 0x08],
            &[3, 4, 5, 0],
            &[0, 0, 0, 0x0e, 0x22, 0x0c],
            &[0x11; 12],
            &[0, 0, 0, 0x41, 0x23],
            &[0x55; 64],
            &[0, 0, 0, 1, 0x24],
        ]
        .concat();
        let mut stream = None;
        until("the listener", || {
            stream = UnixStream::connect(format!("{SOCKETS}/socket")).ok();
            stream.is_some()
        });
        let mut stream = stream.unwrap();
        stream.set_read_timeout(Some(GUARD)).unwrap();
        // A refusal can come, and the other side close, before all of it is sent.
        stream.write_all(&message).ok();
        stream.shutdown(Shutdown::Write).ok();
        let mut heard = vec![0; wanted.len()];
        stream.read_exact(&mut heard).unwrap();
        assert_eq!(heard, wanted);
    }

    fn hex(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            write!(out, "{byte:02x}").unwrap();
        }
        out
    }

    fn directory_reader() {
        let bytes = fs::read(format!("{ROUTES}/directory")).unwrap();
        assert_eq!(
            fs::read_dir(ROUTES).unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
        println!("\ndirectory: {}", hex(&bytes));
    }

    /// What [`other`] starts. In any other run it does nothing.
    #[test]
    fn the_other_side() {
        match std::env::var(ROLE).as_deref() {
            Ok("keyd") => keyd(),
            Ok("caller") => caller(&STORED),
            Ok("caller of a full spool") => caller(&NO_ROOM),
            Ok("directory reader") => directory_reader(),
            _ => {}
        }
    }

    #[test]
    #[ignore = "needs root and Linux"]
    fn a_started_spool_has_one_thread_at_confine_and_answers() {
        let host = Host::new();
        let (unused, frames) = mpsc::channel();
        drop(unused);
        let delivered = vault(&host, frames);
        // A second certificate of the edge behind its own, which is not the one to show.
        let second = DisposableKeys::random()
            .unwrap()
            .configuration(7, install_id());
        let second = String::from_utf8(second[64..].to_vec()).unwrap();
        let second = certificate_of(&second, "edge_certificates = [\"");
        let second = second.iter().map(|byte| format!("{byte:02x}"));
        let second = second.collect::<Vec<_>>().concat();
        let two = host
            .text()
            .replace("\"]\n[client]", &format!("\", \"{second}\"]\n[client]"));
        assert_ne!(two, host.text());
        Host::configure(&signed(&host.keys.owner, &two));
        let mut keyd = Running(other("keyd", KEYD).stdin(Stdio::piped()).spawn().unwrap());
        let edge = pkcs8(&host.keys.edge_link);
        keyd.0.stdin.take().unwrap().write_all(&edge).unwrap();
        until("the socket of edge-keyd", || {
            fs::metadata(format!("{KEYD_DIR}/socket"))
                .is_ok_and(|found| found.mode() & 0o777 == 0o666)
        });

        let log = format!("{ETC}/log");
        let mut started = Running(
            program()
                .stderr(File::create(&log).unwrap())
                .spawn()
                .unwrap(),
        );
        let called = other("caller", SMTPD).status().unwrap();
        let said = || fs::read_to_string(&log).unwrap();
        assert!(called.success(), "{}", said());
        let socket = fs::metadata(format!("{SOCKETS}/socket")).unwrap();
        // Its group is the daemon's, as `socket::bind` leaves it; who may reach it is the directory's matter.
        assert_eq!((socket.uid(), socket.mode() & 0o777), (SPOOLER, 0o666));
        let out = fs::metadata(format!("{OUT_SOCKETS}/socket")).unwrap();
        assert_eq!((out.uid(), out.mode() & 0o7777), (SPOOLER, 0o666));
        // Through the sandbox: TCP to the vault, and the signature from `edge-keyd`. The edge's first certificate is
        // the one that the vault pins.
        assert_eq!(delivered.recv_timeout(GUARD), Ok(DELIVERY), "{}", said());
        assert!(started.0.try_wait().unwrap().is_none(), "{}", said());

        let said = said();
        let first = said.lines().next().unwrap();
        match TEST_MARKER {
            Some(marker) => assert!(first.contains(marker), "{said}"),
            None => assert!(first.contains("landlock "), "{said}"),
        }
        // INV-7.
        for part in ["127.0.0", "/run/", "/var/", "/etc/", "example.org"] {
            assert!(!said.contains(part), "{part} is in {said}");
        }
    }

    fn start_with_restrictive_umask(log: &str) -> Running {
        // Catch a missing chmod even on hosts whose default umask would give mode 0644.
        Running(
            Command::new("/bin/sh")
                .args([
                    "-c",
                    "umask 077; exec \"$1\"",
                    "sh",
                    &format!("{ETC}/program"),
                ])
                .uid(SPOOLER)
                .gid(SPOOLER)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(File::create(log).unwrap())
                .spawn()
                .unwrap(),
        )
    }

    fn directory_inode(path: &str, bytes: &[u8], running: &mut impl FnMut()) -> u64 {
        until("the Directory bytes", || {
            running();
            fs::read(path).is_ok_and(|read| read == bytes)
        });
        let file = fs::symlink_metadata(path).unwrap();
        assert!(file.is_file());
        assert_eq!((file.uid(), file.mode() & 0o7777), (SPOOLER, 0o644));
        let error = fs::symlink_metadata(format!("{ROUTES}/directory.new")).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::NotFound);
        file.ino()
    }

    fn unix_seconds() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    #[test]
    #[ignore = "needs root and Linux"]
    fn a_directory_reaches_the_real_spool_and_its_reader() {
        const DOMAIN: &str = "directory.example";
        const DIR_KEY: [u8; 32] = [0xd1; 32];
        let host = Host::new();
        let (send, frames) = mpsc::channel();
        let delivered = vault(&host, frames);

        let mut keyd = Running(
            other("keyd", KEYD)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .spawn()
                .unwrap(),
        );
        keyd.0
            .stdin
            .take()
            .unwrap()
            .write_all(&pkcs8(&host.keys.edge_link))
            .unwrap();
        until("the socket of edge-keyd", || {
            fs::metadata(format!("{KEYD_DIR}/socket"))
                .is_ok_and(|found| found.mode() & 0o777 == 0o666)
        });

        let log = format!("{ETC}/log");
        let mut started = start_with_restrictive_umask(&log);

        let directory_seed = Zeroizing::new(host.keys.directory.to_bytes());
        let key = ed25519::SigningKey::from_seed(&directory_seed);
        let container = |version| {
            directory::write(
                &directory::Contents {
                    version,
                    expires_at: version + directory::VALID_SECONDS,
                    domains: &[DOMAIN],
                    rows: &[directory::Row {
                        hmac_addr: [0xc1; 32],
                        account: [0xa0; 16],
                    }],
                    dir_key: &DIR_KEY,
                    install_id: &install_id(),
                },
                &key,
            )
            .unwrap()
        };

        let path = format!("{ROUTES}/directory");
        let mut running = || {
            assert!(started.0.try_wait().unwrap().is_none(), "edge-spool exited");
        };

        let version = unix_seconds();
        let first = container(version);
        assert!(send.send(first.clone()).is_ok());
        let first_inode = directory_inode(&path, &first, &mut running);

        let read = other("directory reader", SMTPD).output().unwrap();
        assert!(read.status.success(), "the reader did not succeed");
        let output = String::from_utf8(read.stdout).unwrap();
        let bytes = output
            .lines()
            .find_map(|line| line.strip_prefix("directory: "));
        assert!(
            bytes == Some(hex(&first).as_str()),
            "the reader saw other bytes"
        );

        until("the next second on the test clock", || {
            unix_seconds() > version
        });
        let second = container(version + 1);
        assert!(send.send(second.clone()).is_ok());
        let second_inode = directory_inode(&path, &second, &mut running);
        assert_ne!(second_inode, first_inode);

        assert!(send.send(first).is_ok());
        let older = format!(
            r#"level="ERROR" program="edge-spool" message="a directory is refused" refusal="Older" version="{version}""#
        );
        let said = || fs::read_to_string(&log).unwrap();
        until("the Older refusal", || {
            running();
            said().lines().any(|line| line.contains(&older))
        });
        assert!(fs::read(&path).unwrap() == *second);
        assert_eq!(fs::metadata(&path).unwrap().ino(), second_inode);

        assert!(
            other("caller", SMTPD).output().unwrap().status.success(),
            "the SMTP-side handover failed"
        );
        assert_eq!(delivered.recv_timeout(GUARD), Ok(DELIVERY));
        running();

        // INV-7.
        let said = said().to_ascii_lowercase();
        for part in [
            "127.0.0",
            "/run/",
            "/var/",
            "/etc/",
            "example.org",
            DOMAIN,
            &hex(&DIR_KEY),
        ] {
            assert!(!said.contains(part), "edge-spool logged a fixture value");
        }
    }

    #[test]
    #[ignore = "needs root and Linux"]
    fn a_small_spool_bytes_is_the_limit_of_the_spool() {
        let host = Host::new();
        let text = host.text().replace("[edge]\n", "[edge]\nspool_bytes = 1\n");
        assert_ne!(text, host.text());
        Host::configure(&signed(&host.keys.owner, &text));
        let log = format!("{ETC}/log");
        let _started = Running(
            program()
                .stderr(File::create(&log).unwrap())
                .spawn()
                .unwrap(),
        );
        let called = other("caller of a full spool", SMTPD).status().unwrap();
        assert!(called.success(), "{}", fs::read_to_string(&log).unwrap());
        assert_eq!(entries(&format!("{DATA}/ready")), 0);
    }

    /// The start fails behind the sandbox: the spool has no `ready`.
    #[test]
    #[ignore = "needs root and Linux"]
    fn a_spool_that_does_not_open_ends_with_1_and_no_socket() {
        let _host = Host::new();
        fs::remove_dir(format!("{DATA}/ready")).unwrap();
        let (code, said) = ended();
        assert_eq!(code, Some(1), "{said}");
        assert!(
            said.contains("the directories of the spool are not as they must be"),
            "{said}"
        );
        assert_eq!(entries(SOCKETS), 0, "{said}");
    }
}
