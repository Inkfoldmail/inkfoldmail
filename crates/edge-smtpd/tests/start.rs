#![forbid(unsafe_code)]
//! The program itself, on the files of a host, under its real UID. Root starts these in the `musl` job of CI, each in a
//! run of its own, because they share `/etc/inkfoldmail`. They pass on Linux only.
//!
//! The program ends by itself, so it is looked at while it waits: its standard error is full, and it gives its last
//! line one second.

/// A module, because `clippy.toml` lets only tests unwrap, and not the functions beside them.
#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::{ErrorKind, Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, chown, symlink};
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    use inkfold_config::{TEST_MARKER, load};
    use tokio::net::TcpSocket;

    /// `edge-smtpd` in the edge image (`plan/status/T15g2.md`).
    const EDGE_SMTPD: u32 = 47_101;
    const ETC: &str = "/etc/inkfoldmail";
    const VAR: &str = "/var/lib/inkfoldmail";
    const RUN: &str = "/run/inkfoldmail";
    /// The chain of port 25 (SCR-111). Its folder is root's, 0755.
    const CERTIFICATES: &str = "/var/lib/inkfoldmail/certificate";
    const CERTIFICATE: &str = "/var/lib/inkfoldmail/certificate/smtp.pem";
    /// What the sandbox lets the program reach (card T28c), as the deployment makes it (SCR-059, S1; SCR-088).
    const VIEW: [&str; 3] = [
        "/var/lib/inkfoldmail/routes",
        "/run/inkfoldmail/spool-smtpd",
        "/run/inkfoldmail/keyd-smtpd",
    ];

    /// The folder of the key bundles, which `edge-spool` owns (card T33c).
    const KEYS: &str = "/var/lib/inkfoldmail/keys";
    const EDGE_SPOOL: u32 = 47_105;

    /// What `memory::NEEDED` is, in KiB.
    const NEEDED: &str = "-l 65536";
    const HIGH: u16 = 2525;
    /// What the accounts of [`config`] ask for, in KiB: 844,474,000 bytes for 2 (card T12c5b1; SCR-107, R6).
    const ENOUGH: &str = "-l 824682";

    /// The owner's key and signatures were made once, outside this repository, with the disposable key of 32 bytes `07`:
    /// Ed25519 over the label, the length and the text (SCR-033). A change of `toml` needs new ones.
    const OWNER_KEY: &str = "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c";

    /// The signature for port 25 and the one for `HIGH`, of a test install (SCR-074, rule 5) and of a real one.
    fn signature(test_install: bool, port: u16) -> &'static str {
        match (test_install, port) {
            (true, 25) => {
                "b3cfda48c5b58adceaf4c8745b6d69886029cd478162c188d487d7496074094e\
             1ec80b219c40977c53601fa87a0b87e2d7c257c7aaea3670433fb9ea61275c02"
            }
            (true, _) => {
                "79a3f1e3c38c58735116d7f6676acb08c17ae3eadb52581384779a6503b0d10a\
             0d0843e39052ddf5eed3a6f3a39903365470dfd2a5758ccf17682b0b22f3b50e"
            }
            (false, 25) => {
                "d674b6b8c069275e73a71d2eb37ab304ba6faf20413e739dbd2df806b98bc037\
             e41ffcf3c5ccb152a9f1cf857187a522655bd7f26eccbfcd0d80b0270e517900"
            }
            (false, _) => {
                "cbd91e3584bb784e1d27ac66164fff7c2f664905088d20d73a354922b27ba859\
             a198792e3d73807c792de94c021a0cacc8753bba1fa26fbea4a80b6043b89600"
            }
        }
    }

    /// For port 25, and for a file without `accounts`.
    fn signature_without_accounts(test_install: bool) -> &'static str {
        if test_install {
            "81393edc4a48f34f5c6b92d5e4721dec246bf2180f28d32620268221a2acf423\
             9524c1ec7fe6ee7b1dec9ffc5d7dd6da8f93cd29a8f860c9384f92ea7fb02a0c"
        } else {
            "aeaf5c9a1758bf31f2fbc61ffbd37c2cc781a9985e270103a677a3f9ea8deae0\
             ed4c201d68f82e40079c6c57356f768b04b42be2fc1aed89c5bd0c2839dd3406"
        }
    }

    /// Whose ids this build takes.
    const TEST_INSTALL: bool = TEST_MARKER.is_some();

    fn install_id(test_install: bool) -> [u8; 16] {
        let mut id = [0xa5; 16];
        if test_install {
            id[..12].fill(0);
        }
        id
    }

    fn bytes(hex: &str) -> Vec<u8> {
        let digits = hex.as_bytes().chunks(2);
        digits
            .map(|two| u8::from_str_radix(str::from_utf8(two).unwrap(), 16).unwrap())
            .collect()
    }

    /// The file of version 7. The key of the Directory is the owner's, whose private half the tests have.
    fn config(test_install: bool, port: u16) -> Vec<u8> {
        let signature = signature(test_install, port);
        signed_file(test_install, port, "accounts = 2\n", signature)
    }

    fn signed_file(test_install: bool, port: u16, accounts: &str, signature: &str) -> Vec<u8> {
        let id = install_id(test_install)
            .map(|byte| format!("{byte:02x}"))
            .concat();
        let toml = format!(
            "version = 7\ninstall_id = \"{id}\"\n{accounts}[edge]\nhost_name = \"mx.example.org\"\nsmtp_listen = \"127.0.0.1:{port}\"\n\
         resolver = \"127.0.0.1:53\"\npostmaster = \"anna@example.org\"\n[vault]\ndirectory_key = \"{OWNER_KEY}\"\n"
        );
        [bytes(signature), toml.into_bytes()].concat()
    }

    /// Base64 (RFC 4648, 4).
    fn base64(bytes: &[u8]) -> String {
        const DIGITS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut text = String::new();
        for part in bytes.chunks(3) {
            let mut three = [0; 3];
            three[..part.len()].copy_from_slice(part);
            let bits = u32::from_be_bytes([0, three[0], three[1], three[2]]);
            for place in 0..4 {
                if place <= part.len() {
                    text.push(char::from(DIGITS[(bits >> (18 - 6 * place) & 63) as usize]));
                } else {
                    text.push('=');
                }
            }
        }
        text
    }

    fn pem(label: &str, content: &[u8]) -> Vec<u8> {
        let text = base64(content);
        let lines = text.as_bytes().chunks(64).map(str::from_utf8);
        let lines = lines.collect::<Result<Vec<_>, _>>().unwrap().join("\n");
        format!("-----BEGIN {label}-----\n{lines}\n-----END {label}-----\n").into_bytes()
    }

    /// A certificate over the disposable Ed25519 key above (RFC 8410 has what stands before its 32 bytes).
    fn chain() -> Vec<u8> {
        let spki = [bytes("302a300506032b6570032100"), bytes(OWNER_KEY)].concat();
        let validity = ["260101000000Z", "360101000000Z"];
        pem(
            "CERTIFICATE",
            &inkfold_testkit::certificate(&spki, validity),
        )
    }

    fn set_mode(path: &str, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    /// The certificate file as root writes it, over whatever was there.
    fn put_certificate(content: &[u8]) {
        fs::remove_file(CERTIFICATE).ok();
        fs::write(CERTIFICATE, content).unwrap();
        set_mode(CERTIFICATE, 0o644);
    }

    /// The mark of a file that nobody has seen here.
    fn mark(version: u64) -> Vec<u8> {
        [&version.to_be_bytes()[..], &[0xee; 32]].concat()
    }

    /// The files of a host, with the mark of version 6. Removed at the end.
    struct Host {
        shared: &'static Path,
        mark: PathBuf,
    }

    impl Host {
        /// Fails where an install is.
        fn new(port: u16) -> Self {
            fs::create_dir(ETC).unwrap();
            // Before there is a `Host`, whose end removes all three: one may be somebody's.
            if let Err(error) = fs::create_dir(VAR) {
                fs::remove_dir(ETC).unwrap();
                panic!("{VAR}: {error}");
            }
            if let Err(error) = fs::create_dir(RUN) {
                fs::remove_dir(ETC).unwrap();
                fs::remove_dir(VAR).unwrap();
                panic!("{RUN}: {error}");
            }
            let own = Path::new(VAR).join("edge-smtpd");
            let host = Self {
                shared: Path::new(ETC),
                mark: own.join("config-mark"),
            };
            fs::create_dir(&own).unwrap();
            for (directory, mode) in [(host.shared, 0o755), (Path::new(VAR), 0o755), (&own, 0o700)]
            {
                fs::set_permissions(directory, fs::Permissions::from_mode(mode)).unwrap();
            }
            chown(&own, Some(EDGE_SMTPD), Some(EDGE_SMTPD)).unwrap();
            fs::set_permissions(RUN, fs::Permissions::from_mode(0o755)).unwrap();
            for directory in VIEW {
                fs::create_dir(directory).unwrap();
                fs::set_permissions(directory, fs::Permissions::from_mode(0o710)).unwrap();
                chown(directory, None, Some(EDGE_SMTPD)).unwrap();
            }
            make_keys_folder();
            host.write("config", &config(TEST_INSTALL, port));
            host.write("owner-key", &bytes(OWNER_KEY));
            host.write("install-id", &install_id(TEST_INSTALL));
            host.set_mark(6);
            fs::create_dir(CERTIFICATES).unwrap();
            set_mode(CERTIFICATES, 0o755);
            put_certificate(&chain());
            // Where the UID may run it.
            let program = host.shared.join("program");
            fs::copy(env!("CARGO_BIN_EXE_edge-smtpd"), &program).unwrap();
            fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
            host
        }

        fn write(&self, name: &str, content: &[u8]) {
            let path = self.shared.join(name);
            fs::write(&path, content).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        }

        fn set_mark(&self, version: u64) {
            fs::write(&self.mark, mark(version)).unwrap();
            chown(&self.mark, Some(EDGE_SMTPD), Some(EDGE_SMTPD)).unwrap();
            fs::set_permissions(&self.mark, fs::Permissions::from_mode(0o600)).unwrap();
        }

        fn mark(&self) -> Vec<u8> {
            fs::read(&self.mark).unwrap()
        }
    }

    impl Drop for Host {
        fn drop(&mut self) {
            fs::remove_dir_all(ETC).ok();
            fs::remove_dir_all(VAR).ok();
            fs::remove_dir_all(RUN).ok();
        }
    }

    fn make_keys_folder() {
        fs::create_dir(KEYS).unwrap();
        set_keys_folder(EDGE_SPOOL, EDGE_SMTPD, 0o710);
    }

    fn set_keys_folder(owner: u32, group: u32, mode: u32) {
        chown(KEYS, Some(owner), Some(group)).unwrap();
        fs::set_permissions(KEYS, fs::Permissions::from_mode(mode)).unwrap();
    }

    struct Running(Child);

    impl Running {
        fn proc(&self) -> PathBuf {
            PathBuf::from(format!("/proc/{}", self.0.id()))
        }
    }

    impl Drop for Running {
        fn drop(&mut self) {
            self.0.kill().ok();
            self.0.wait().ok();
        }
    }

    /// What the system says of a process.
    #[derive(Debug)]
    struct Process {
        /// The capability sets of each of its threads.
        capabilities: Vec<String>,
        /// `NoNewPrivs` and `Seccomp` of each of its threads.
        confined: Vec<String>,
        /// The owner of its files in `/proc`: root, if it is not dumpable.
        owner: u32,
        core_limit: Vec<String>,
        /// `VmLck`: how much of its memory is locked, in KiB.
        locked: u64,
    }

    impl Process {
        fn look(proc: &Path) -> Self {
            let (mut capabilities, mut confined) = (Vec::new(), Vec::new());
            for task in tasks(proc) {
                let status = fs::read_to_string(task.join("status")).unwrap();
                let sets = status.lines().filter(|line| line.starts_with("Cap"));
                capabilities.extend(sets.map(str::to_owned));
                let walls = status
                    .lines()
                    .filter(|line| line.starts_with("NoNewPrivs:") || line.starts_with("Seccomp:"));
                confined.extend(walls.map(str::to_owned));
            }
            let status = fs::read_to_string(proc.join("status")).unwrap();
            let locked = status
                .lines()
                .find_map(|line| line.strip_prefix("VmLck:"))
                .unwrap();
            let limits = fs::read_to_string(proc.join("limits")).unwrap();
            let core = limits
                .lines()
                .find_map(|line| line.strip_prefix("Max core file size"))
                .unwrap();
            Self {
                capabilities,
                confined,
                owner: fs::metadata(proc.join("status")).unwrap().uid(),
                core_limit: core.split_whitespace().take(2).map(str::to_owned).collect(),
                locked: locked.split_whitespace().next().unwrap().parse().unwrap(),
            }
        }

        /// One set of each thread, by its name.
        fn set(&self, name: &str) -> Vec<&str> {
            let sets = self.capabilities.iter();
            sets.filter_map(|line| line.strip_prefix(name)?.strip_prefix(":\t"))
                .collect()
        }
    }

    fn tasks(proc: &Path) -> Vec<PathBuf> {
        let tasks = fs::read_dir(proc.join("task")).unwrap();
        tasks.map(|task| task.unwrap().path()).collect()
    }

    fn until(what: &str, mut done: impl FnMut() -> bool) {
        let end = Instant::now() + Duration::from_secs(10);
        while !done() {
            assert!(Instant::now() < end, "{what}");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// What one start showed, while the program waited, and what it wrote.
    struct Seen {
        held: bool,
        process: Process,
        said: String,
    }

    /// Whether a process has `port`. The socket that asks does not share it, so it also sees one that does not listen.
    fn is_held(port: u16) -> bool {
        let socket = TcpSocket::new_v4().unwrap();
        match socket.bind(SocketAddr::from(([127, 0, 0, 1], port))) {
            Ok(()) => false,
            Err(error) => {
                assert_eq!(error.kind(), ErrorKind::AddrInUse);
                true
            }
        }
    }

    /// A standard error that takes no byte before `fill` bytes are read from the other end.
    fn full() -> (UnixStream, OwnedFd, usize) {
        let (reader, mut writer) = UnixStream::pair().unwrap();
        writer.set_nonblocking(true).unwrap();
        let mut fill = 0;
        for size in [4096, 1] {
            loop {
                match writer.write(&vec![0; size]) {
                    Ok(written) => fill += written,
                    Err(error) => {
                        assert_eq!(error.kind(), ErrorKind::WouldBlock);
                        break;
                    }
                }
            }
        }
        writer.set_nonblocking(false).unwrap();
        reader
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        (reader, writer.into(), fill)
    }

    /// `program` under the UID of `edge-smtpd`, with a limit on locked memory, any size of a core file, and
    /// `NET_BIND_SERVICE` or no capability. `sh` and `setpriv` become it, so it has the number of the child.
    fn under_its_uid(limit: &str, capability: bool, program: &str) -> Command {
        let set = if capability {
            "-all,+net_bind_service"
        } else {
            "-all"
        };
        let mut command = Command::new("sh");
        command
            .arg("-c")
            .arg(format!(
                "ulimit -c unlimited && ulimit {limit} && exec setpriv --reuid {EDGE_SMTPD} --regid {EDGE_SMTPD} \
                 --clear-groups --inh-caps={set} --ambient-caps={set} {program}"
            ))
            .stdin(Stdio::null())
            .stdout(Stdio::null());
        command
    }

    fn start(port: u16, limit: &str, capability: bool) -> Seen {
        assert!(!is_held(port), "somebody else has the port {port}");
        let (mut reader, stderr, fill) = full();
        let mut command = under_its_uid(limit, capability, &format!("{ETC}/program"));
        let mut child = Running(command.stderr(stderr).spawn().unwrap());
        // It has the other end of `reader`.
        drop(command);
        let proc = child.proc();
        // A second thread is the one that writes: every step of the start is over.
        until("its last line", || tasks(&proc).len() == 2);
        let held = is_held(port);
        let connected = TcpStream::connect(("127.0.0.1", port));
        let process = Process::look(&proc);
        // Else what was seen above is what an ended process leaves.
        assert!(child.0.try_wait().unwrap().is_none(), "it ended too early");
        assert_eq!(connected.unwrap_err().kind(), ErrorKind::ConnectionRefused);

        reader.read_exact(&mut vec![0; fill]).unwrap();
        let mut said = String::new();
        reader.read_to_string(&mut said).unwrap();
        assert_eq!(child.0.wait().unwrap().code(), Some(1), "{said}");
        println!("port {port}, ulimit {limit}, capability {capability}: held {held}, {process:?}");
        println!("{said}");
        Seen {
            held,
            process,
            said,
        }
    }

    /// The whole start: the port was held and refused a connection, nothing is left of the capability, and the line came.
    fn comes_to_the_directory(port: u16, capability: bool) {
        reaches_the_directory(&Host::new(port), port, capability);
    }

    fn reaches_the_directory(host: &Host, port: u16, capability: bool) {
        let seen = start(port, ENOUGH, capability);
        assert!(seen.held);
        for set in ["CapInh", "CapPrm", "CapEff", "CapAmb"] {
            // The thread of the log has sets of its own.
            assert_eq!(seen.process.set(set), ["0000000000000000"; 2], "{set}");
        }
        // The program and the thread of its log (card T28c).
        let confined = ["NoNewPrivs:\t1", "Seccomp:\t2"];
        assert_eq!(seen.process.confined, [confined; 2].concat());
        assert_eq!(seen.process.owner, 0);
        assert_eq!(seen.process.core_limit, ["0", "0"]);
        assert!(seen.process.locked > 0, "its memory is not locked");

        let messages: Vec<_> = seen
            .said
            .lines()
            .map(|line| line.split_once(" level=").unwrap().1)
            .collect();
        let marker = TEST_MARKER
            .map(|marker| format!("\"INFO\" program=\"edge-smtpd\" message=\"{marker}\""));
        let last = "\"ERROR\" program=\"edge-smtpd\" message=\"no Directory, not listening\"";
        let first = messages.len() - 2;
        assert_eq!(messages[..first], Vec::from_iter(&marker));
        let version = messages[first];
        assert!(version.contains(" message=\"landlock "), "{version}");
        assert!(version.contains(" abi=\""), "{version}");
        assert_eq!(messages[first + 1], last);
        // The file was taken, and with it the mark was raised.
        assert_eq!(host.mark()[..8], 7_u64.to_be_bytes());
        assert_ne!(host.mark(), mark(7));
    }

    fn refuses(port: u16, limit: &str, capability: bool, line: &str) {
        let seen = start(port, limit, capability);
        assert!(!seen.held, "{line}");
        let said = format!("edge-smtpd: refusing to start: {line}\n");
        assert_eq!(seen.said, said);
    }

    /// Without root, so that every run checks the signatures that are written out here.
    #[test]
    fn the_files_of_these_tests_are_good_ones() {
        for (form, port) in [(false, 25), (false, HIGH), (true, 25), (true, HIGH)] {
            let file = config(form, port);
            let verified = load(&file, &bytes(OWNER_KEY), &install_id(form), &mark(6)).unwrap();
            let edge = verified.edge().unwrap();
            assert_eq!(edge.smtp_listen, SocketAddr::from(([127, 0, 0, 1], port)));
            assert_eq!(edge.host_name.as_str(), "mx.example.org");
            assert_eq!(verified.accounts(), Ok(2));
        }
        for form in [false, true] {
            let file = signed_file(form, 25, "", signature_without_accounts(form));
            let verified = load(&file, &bytes(OWNER_KEY), &install_id(form), &mark(6)).unwrap();
            assert!(verified.accounts().is_err());
        }
    }

    #[test]
    #[ignore = "needs root and Linux"]
    fn inv_1_port_25_is_held_without_listening_and_the_capability_is_gone() {
        // Another program that is started the same way has all that is gone from ours.
        let other = under_its_uid(NEEDED, true, "sleep 60").spawn().unwrap();
        let other = Running(other);
        until("sleep", || {
            fs::read_to_string(other.proc().join("comm")).unwrap() == "sleep\n"
        });
        let seen = Process::look(&other.proc());
        println!("another program: {seen:?}");
        for set in ["CapInh", "CapPrm", "CapEff", "CapAmb"] {
            assert_eq!(seen.set(set), ["0000000000000400"], "{set}");
        }
        assert_eq!(seen.owner, EDGE_SMTPD);
        assert_eq!(seen.core_limit, ["unlimited", "unlimited"]);
        assert_eq!(seen.locked, 0);
        assert_eq!(seen.confined, ["NoNewPrivs:\t0", "Seccomp:\t0"]);

        comes_to_the_directory(25, true);
    }

    #[test]
    #[ignore = "needs root and Linux"]
    fn a_high_port_needs_no_capability_and_runs_the_same_code() {
        comes_to_the_directory(HIGH, false);
    }

    /// Card T28c. The port is bound before the sandbox (SCR-074), and the log has not begun.
    #[test]
    #[ignore = "needs root and Linux"]
    fn inv_1_a_place_of_the_sandbox_that_is_missing_is_a_refusal() {
        let _host = Host::new(HIGH);
        for directory in VIEW {
            fs::remove_dir(directory).unwrap();
            let seen = start(HIGH, ENOUGH, false);
            let line = "edge-smtpd: refusing to start: a path of the sandbox is missing\n";
            assert_eq!(seen.said, line, "{directory}");
            fs::create_dir(directory).unwrap();
        }
    }

    /// Card T33c. The folder of the key bundles is looked at before the sandbox, and nothing repairs it.
    #[test]
    #[ignore = "needs root and Linux"]
    fn inv_1_a_keys_folder_that_is_not_as_it_must_be_is_a_refusal() {
        let _host = Host::new(HIGH);
        let line = "the folder of the key bundles is not as it must be";
        // As `Host` makes it, it is taken: the start goes on past it.
        let taken = start(HIGH, ENOUGH, false);
        assert!(!taken.said.contains(line), "{}", taken.said);
        for (owner, group, mode) in [
            (EDGE_SMTPD, EDGE_SMTPD, 0o710),
            (0, EDGE_SMTPD, 0o710),
            (EDGE_SPOOL, EDGE_SPOOL, 0o710),
            (EDGE_SPOOL, EDGE_SMTPD, 0o750),
            (EDGE_SPOOL, EDGE_SMTPD, 0o770),
        ] {
            set_keys_folder(owner, group, mode);
            refuses(HIGH, ENOUGH, false, line);
        }
        fs::remove_dir(KEYS).unwrap();
        refuses(HIGH, ENOUGH, false, line);
        // A link to a folder that is as it must be.
        let other = format!("{VAR}/other");
        fs::create_dir(&other).unwrap();
        chown(&other, Some(EDGE_SPOOL), Some(EDGE_SMTPD)).unwrap();
        fs::set_permissions(&other, fs::Permissions::from_mode(0o710)).unwrap();
        std::os::unix::fs::symlink(&other, KEYS).unwrap();
        refuses(HIGH, ENOUGH, false, line);
    }

    #[test]
    #[ignore = "needs root and Linux"]
    fn port_25_without_the_capability_is_a_refusal() {
        let _host = Host::new(25);
        let line =
            "the port of edge.smtp_listen: a port below 1024 needs the capability NET_BIND_SERVICE";
        refuses(25, ENOUGH, false, line);
    }

    /// It shows that the program holds no port while it writes its refusal, and that the mark is as it was. A port that was
    /// bound and closed again before would not be seen. That there is none is held by the code: the address exists only as
    /// what `installed` gives for a good file.
    #[test]
    #[ignore = "needs root and Linux"]
    fn inv_8_a_configuration_that_is_refused_binds_nothing() {
        let host = Host::new(25);
        let good = config(TEST_INSTALL, 25);
        let refuses = |what| {
            let before = host.mark();
            refuses(25, NEEDED, true, what);
            assert_eq!(host.mark(), before, "{what}");
        };

        let unsigned = [&[0; 64], &good[64..]].concat();
        let mut changed = good.clone();
        *changed.last_mut().unwrap() ^= 1;
        for file in [unsigned, changed] {
            host.write("config", &file);
            refuses("the configuration has no good signature");
        }
        fs::remove_file(format!("{ETC}/config")).unwrap();
        refuses("a file of the configuration is missing or is not as it must be");
        host.write("config", &good);

        host.set_mark(8);
        refuses("the configuration is older than the last one");
        host.set_mark(6);

        let mut other = install_id(TEST_INSTALL);
        other[15] ^= 1;
        host.write("install-id", &other);
        refuses("the configuration is for another install");
        // The file and the host agree, and this build takes no id of that kind (SCR-074, rule 2).
        host.write("install-id", &install_id(!TEST_INSTALL));
        host.write("config", &config(!TEST_INSTALL, 25));
        refuses("the configuration is for another install");
    }

    /// Card T12c2b, tests 10 and 11. There is no Directory either, and the certificate comes first. That a start with the
    /// file also listens is card T12c5b1's to show.
    #[test]
    #[ignore = "needs root and Linux"]
    fn a_certificate_put_in_place_after_a_refused_start_is_taken() {
        let host = Host::new(25);
        fs::remove_file(CERTIFICATE).unwrap();
        refuses(25, ENOUGH, true, "the certificate of port 25: no file");
        put_certificate(&chain());
        reaches_the_directory(&host, 25, true);
    }

    /// Card T12c2b, test 8: one line, the failure code, and the port is free while the line is written.
    #[test]
    #[ignore = "needs root and Linux"]
    fn inv_8_a_bad_certificate_file_is_one_line_and_no_port() {
        let _host = Host::new(25);
        let refuses = |reason| {
            let line = format!("the certificate of port 25: {reason}");
            refuses(25, ENOUGH, true, &line);
        };

        fs::remove_file(CERTIFICATE).unwrap();
        refuses("no file");
        let good = format!("{CERTIFICATES}/good.pem");
        fs::write(&good, chain()).unwrap();
        set_mode(&good, 0o644);
        symlink(&good, CERTIFICATE).unwrap();
        refuses("not a regular file");
        let mut long = chain();
        long.resize(65_537, b'\n');
        put_certificate(&long);
        refuses("too long");
        put_certificate(&[chain(), pem("PRIVATE KEY", b"planted-marker")].concat());
        refuses("another block or text");
        put_certificate(&pem("CERTIFICATE", b"planted-marker"));
        refuses("the first block is not a certificate");
    }

    /// Card T12c2b, test 6a.
    #[test]
    #[ignore = "needs root and Linux"]
    fn inv_8_the_certificate_file_is_checked_with_real_uids() {
        let _host = Host::new(25);
        let refuses = |reason| {
            let line = format!("the certificate of port 25: {reason}");
            refuses(25, ENOUGH, true, &line);
        };

        // The program's own user is another owner than root too.
        chown(CERTIFICATE, Some(EDGE_SMTPD), None).unwrap();
        refuses("not root's");
        chown(CERTIFICATE, Some(0), None).unwrap();
        for mode in [0o664, 0o646] {
            set_mode(CERTIFICATE, mode);
            refuses("writable by group or others");
        }
        set_mode(CERTIFICATE, 0o600);
        refuses("cannot be read");
    }

    /// Card T12c2b, test 9.
    #[test]
    #[ignore = "needs root and Linux"]
    fn inv_8_a_refused_configuration_comes_before_the_certificate() {
        let host = Host::new(25);
        fs::remove_file(CERTIFICATE).unwrap();
        host.write(
            "config",
            &[&[0; 64], &config(TEST_INSTALL, 25)[64..]].concat(),
        );
        refuses(25, NEEDED, true, "the configuration has no good signature");
    }

    /// Card T12c5b1, test 12. The second check of locked memory comes after the configuration and before the port.
    #[test]
    #[ignore = "needs root and Linux"]
    fn inv_1_a_limit_below_what_the_accounts_need_or_no_accounts_is_no_start() {
        let host = Host::new(25);
        let line = "locked memory: the limit on locked memory (RLIMIT_MEMLOCK) is below what the configured accounts \
                need; raise it in the unit (LimitMEMLOCK=) or in the container's settings (memlock)";
        refuses(25, "-l 824681", true, line);
        let without = signed_file(TEST_INSTALL, 25, "", signature_without_accounts(TEST_INSTALL));
        host.write("config", &without);
        let line = "the configuration has a wrong value or lacks a table";
        refuses(25, ENOUGH, true, line);
    }

    /// 64 KiB are too few for the lock itself. With 1 KiB below the figure it passes, and step 4 refuses: it reads the soft
    /// limit. Both come before the configuration, which is not even looked at: there is none.
    #[test]
    #[ignore = "needs root and Linux"]
    fn inv_1_a_limit_that_is_too_low_ends_the_start_before_the_configuration() {
        let host = Host::new(25);
        fs::remove_file(format!("{ETC}/config")).unwrap();
        let line = "step 3, locked memory: the limit on locked memory (RLIMIT_MEMLOCK) is too low; \
                raise it in the unit (LimitMEMLOCK=) or in the container's settings (memlock)";
        for limit in ["-l 64", "-S -l 65535"] {
            refuses(25, limit, true, line);
            assert_eq!(host.mark(), mark(6), "{limit}");
        }
    }
}
