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
        // The first start took the file and raised the mark: the same version with other content would not be taken.
        host.set_mark(6);
        let without = signed_file(
            TEST_INSTALL,
            25,
            "",
            signature_without_accounts(TEST_INSTALL),
        );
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

    /// A release sees the Directory and refuses before listen because it has no production weights.
    #[test]
    #[ignore = "needs root, Linux and a release build"]
    fn a_release_with_a_good_directory_does_not_listen() {
        use inkfold_signed::directory::{Contents, Row, VALID_SECONDS, row_key, write};
        use inkfold_signed::ed25519::SigningKey;

        assert_eq!(TEST_MARKER, None);
        let _host = Host::new(HIGH);
        let routes = VIEW[0];
        chown(routes, Some(EDGE_SPOOL), Some(EDGE_SMTPD)).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let domains = ["example.org"];
        let dir_key = [0x0d; 32];
        let row = Row {
            hmac_addr: row_key(&dir_key, &domains, b"anna", b"example.org").unwrap(),
            account: [0xa1; 16],
        };
        let contents = Contents {
            version: now,
            expires_at: now + VALID_SECONDS,
            domains: &domains,
            rows: &[row],
            dir_key: &dir_key,
            install_id: &install_id(false),
        };
        let directory = write(&contents, &SigningKey::from_seed(&[7; 32])).unwrap();
        let path = format!("{routes}/directory");
        fs::write(&path, &directory[..]).unwrap();
        set_mode(&path, 0o644);
        chown(&path, Some(EDGE_SPOOL), Some(EDGE_SMTPD)).unwrap();

        let seen = start(HIGH, ENOUGH, false);
        let line = " message=\"no table of weights for a release, not listening\"";
        assert_eq!(
            seen.said
                .lines()
                .filter(|entry| entry.ends_with(line))
                .count(),
            1,
            "{}",
            seen.said
        );
    }

    // ---- Card T12c5b1: the program that listens, in a test install with the real `edge-keyd` and `edge-spool`. Only a
    // build with the marker of a test install listens, so these run in the step that builds that form. Each asserts it.
    mod install_tests {
        use std::collections::BTreeSet;
        use std::fmt::Write as _;
        use std::io::{self, BufRead, BufReader};
        use std::os::unix::net::UnixStream;
        use std::sync::Arc;
        use std::sync::mpsc;
        use std::thread;

        use inkfold_keybundle::MOST_AHEAD;
        use inkfold_pgp::{SecretKey, open_message};
        use inkfold_signed::directory::{Contents, Row, VALID_SECONDS, row_key, write};
        use inkfold_signed::ed25519::{self, SigningKey};
        use inkfold_signed::fields::{self, Value};
        use inkfold_signed::labels::KEYBUNDLE;
        use inkfold_testkit::certificate;
        use inkfold_testkit::install::{Install, in_an_install, pkcs8, signed};
        use rustls::client::danger::{
            HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
        };
        use rustls::crypto::aws_lc_rs::default_provider;
        use rustls::crypto::verify_tls13_signature;
        use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
        use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme};

        use super::*;

        const PROGRAMS: &str = "T31A1_PROGRAMS";
        const LIMIT: Duration = Duration::from_secs(20);
        const ALICE: [u8; 16] = [0xa1; 16];
        const DIR_KEY: [u8; 32] = [0x0d; 32];
        const SEAL_SEED: [u8; 32] = [0x5e; 32];
        const ROUTES_FILE: &str = "/var/lib/inkfoldmail/routes/directory";
        const SPOOL_SOCKET: &str = "/run/inkfoldmail/spool-smtpd/socket";
        const KEYD_SOCKET: &str = "/run/inkfoldmail/keyd-smtpd/socket";
        const SPOOL_FOLDERS: [&str; 3] = [
            "/var/spool/inkfoldmail/staging",
            "/var/spool/inkfoldmail/tmp",
            "/var/spool/inkfoldmail/ready",
        ];
        const PORT: u16 = 2525;
        const MARK: &str = "marker-body-t12c5b1";

        fn programs() -> PathBuf {
            assert_ne!(
                TEST_MARKER, None,
                "run in a build with the test-install form"
            );
            PathBuf::from(std::env::var_os(PROGRAMS).expect("the step sets it"))
        }

        fn hex(bytes: &[u8]) -> String {
            let mut out = String::with_capacity(bytes.len() * 2);
            for byte in bytes {
                write!(out, "{byte:02x}").unwrap();
            }
            out
        }

        fn now() -> u64 {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
            now.unwrap().as_secs()
        }

        fn openssl(arguments: &[&str], input: &[u8]) -> Vec<u8> {
            let mut child = Command::new("openssl")
                .args(arguments)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            child.stdin.take().unwrap().write_all(input).unwrap();
            let done = child.wait_with_output().unwrap();
            assert!(done.status.success() && !done.stdout.is_empty());
            done.stdout
        }

        /// A disposable P-256 key of port 25, which `edge-keyd` signs with and `edge-smtpd` offers (T13, D-5): its
        /// PKCS #8, and its certificate.
        struct Port25 {
            key: Vec<u8>,
            der: Vec<u8>,
        }

        impl Port25 {
            fn new() -> Self {
                let curve = "ec_paramgen_curve:P-256";
                let made = openssl(&["genpkey", "-algorithm", "EC", "-pkeyopt", curve], &[]);
                let key = openssl(&["pkcs8", "-topk8", "-nocrypt", "-outform", "DER"], &made);
                let spki = openssl(&["pkey", "-pubout", "-outform", "DER"], &made);
                let der = certificate(&spki, ["200101000000Z", "20990101000000Z"]);
                Self { key, der }
            }

            fn put(&self) {
                put_certificate(&pem("CERTIFICATE", &self.der));
            }
        }

        /// The certificate of an Ed25519 key, as `edge-spool` and the vault pin it.
        fn link_certificate(public: &[u8; 32]) -> Vec<u8> {
            let spki = [&bytes("302a300506032b6570032100")[..], public].concat();
            certificate(&spki, ["200101000000Z", "20990101000000Z"])
        }

        fn configuration(
            install: &Install,
            version: u64,
            listen: &str,
            postmaster: &str,
        ) -> Vec<u8> {
            let keys = &install.keys;
            let public = |key: &[u8; 32]| hex(key);
            let toml = format!(
                "version = {version}\ninstall_id = \"{id}\"\naccounts = 2\n\
                 [edge]\nhost_name = \"mx.example.org\"\nsmtp_listen = \"{listen}\"\nresolver = \"127.0.0.1:5353\"\n\
                 postmaster = \"{postmaster}\"\n[[edge.seal_keys]]\nepoch = 1\nkey = \"{seal}\"\n\
                 [vault]\ndirectory_key = \"{directory}\"\n\
                 [[dkim]]\ndomain = \"example.org\"\ned25519_selector = \"e1\"\nrsa_selector = \"r1\"\n\
                 [link]\nvault = \"127.0.0.1:7443\"\nvault_certificate = \"{vault}\"\nedge_certificates = [\"{edge}\"]\n\
                 [[pins]]\naccount = \"{account}\"\naik = \"{aik}\"\n",
                id = hex(&install.id),
                seal = public(&SigningKey::from_seed(&SEAL_SEED).public_half()),
                directory = public(keys.directory.verifying_key().as_bytes()),
                vault = hex(&link_certificate(
                    keys.vault_link.verifying_key().as_bytes()
                )),
                edge = hex(&link_certificate(keys.edge_link.verifying_key().as_bytes())),
                account = hex(&ALICE),
                aik = hex(&SigningKey::from_seed(&[0xa1; 32]).public_half()),
            );
            signed(&keys.owner, &toml)
        }

        /// As `edge-spool` writes it: a new file that takes the name, of its user.
        fn put_directory(install: &Install, install_id: [u8; 16], version: u64, locals: &[&str]) {
            let domains = ["example.org"];
            let rows: Vec<_> = locals
                .iter()
                .map(|local| Row {
                    hmac_addr: row_key(&DIR_KEY, &domains, local.as_bytes(), b"example.org")
                        .unwrap(),
                    account: ALICE,
                })
                .collect();
            let contents = Contents {
                version,
                expires_at: version + VALID_SECONDS,
                domains: &domains,
                rows: &rows,
                dir_key: &DIR_KEY,
                install_id: &install_id,
            };
            let key = SigningKey::from_seed(install.keys.directory.as_bytes());
            let directory = write(&contents, &key).unwrap();
            let new = format!("{ROUTES_FILE}.new");
            fs::write(&new, &directory[..]).unwrap();
            set_mode(&new, 0o644);
            chown(&new, Some(EDGE_SPOOL), Some(EDGE_SMTPD)).unwrap();
            fs::rename(new, ROUTES_FILE).unwrap();
        }

        fn dearmor(armored: &str) -> Vec<u8> {
            let lines = armored.lines().skip_while(|line| !line.is_empty());
            let body = lines.take_while(|line| !line.starts_with('=') && !line.starts_with('-'));
            let (mut out, mut held, mut bits) = (Vec::new(), 0u32, 0);
            for byte in body.flat_map(str::bytes) {
                let value = match byte {
                    b'A'..=b'Z' => byte - b'A',
                    b'a'..=b'z' => byte - b'a' + 26,
                    b'0'..=b'9' => byte - b'0' + 52,
                    b'+' => 62,
                    b'/' => 63,
                    _ => continue,
                };
                held = held << 6 | u32::from(value);
                bits += 6;
                if bits >= 8 {
                    bits -= 8;
                    out.push((held >> bits).to_be_bytes()[3]);
                    held &= (1 << bits) - 1;
                }
            }
            out
        }

        /// The test key of RFC 9980, A.1, that a sealed record is opened with.
        fn secret_key() -> SecretKey {
            let armored = include_str!("../../../vectors/third-party/pgp/a1-1-secret-key.asc");
            SecretKey::from_bytes(&dearmor(armored), &mut budget()).unwrap()
        }

        fn budget() -> inkfold_pgp::Budget {
            inkfold_pgp::Budget {
                bytes: 1 << 30,
                packets: 100,
                depth: 2,
            }
        }

        /// The X-Wing public key of appendix C, which the bundle names.
        fn xwing() -> Vec<u8> {
            let text = include_str!("../../../vectors/third-party/hpke/xwing-11-appendix-C.txt");
            let line = text
                .lines()
                .find_map(|line| line.strip_prefix("pk: "))
                .unwrap();
            bytes(line)
        }

        /// The `KeyBundle` of Alice, as `edge-spool` would store it.
        fn put_bundle(install: &Install) {
            let armored = include_str!("../../../vectors/third-party/pgp/a1-2-public-key.asc");
            let cert = dearmor(armored);
            let mut bundle = Vec::new();
            fields::write(
                KEYBUNDLE,
                &[
                    Value::Id(&ALICE),
                    Value::U64(5),
                    Value::Bytes(&cert),
                    Value::Structure(&[Value::Bytes(&2u16.to_be_bytes()), Value::Bytes(&xwing())]),
                    Value::Bytes(&[]),
                    Value::Bytes(&[8; 32]),
                    Value::U64(now() + MOST_AHEAD.as_secs() / 2),
                    Value::Id(&install.id),
                ],
                &mut bundle,
            );
            let aik = SigningKey::from_seed(&[0xa1; 32]);
            let signature = ed25519::sign(KEYBUNDLE, &aik, &bundle).unwrap();
            bundle.extend_from_slice(&signature);
            let path = format!("{KEYS}/{}", hex(&ALICE));
            fs::write(&path, bundle).unwrap();
            set_mode(&path, 0o644);
            chown(&path, Some(EDGE_SPOOL), Some(EDGE_SMTPD)).unwrap();
        }

        /// The install with its files in place, the Directory, Alice's bundle, and a P-256 certificate.
        fn prepare(install: &mut Install, listen: &str, postmaster: &str) -> Port25 {
            install
                .place(&configuration(install, 3, listen, postmaster))
                .unwrap();
            put_directory(install, install.id, now(), &["anna", "postmaster"]);
            put_bundle(install);
            let port_25 = Port25::new();
            port_25.put();
            install.plant("the body", MARK.as_bytes()).unwrap();
            install.plant("the sender", b"sender-t12c5b1").unwrap();
            install.plant("the key of port 25", &port_25.key).unwrap();
            port_25
        }

        /// `edge-keyd` with the keys of the install, then `edge-spool`.
        fn start_daemons(install: &mut Install, port_25: &Port25) {
            let size = "rsa_keygen_bits:2048";
            let made = openssl(&["genpkey", "-algorithm", "RSA", "-pkeyopt", size], &[]);
            let rsa = openssl(&["pkcs8", "-topk8", "-nocrypt", "-outform", "DER"], &made);
            let keys = [
                port_25.key.clone(),
                pkcs8(&install.keys.edge_link),
                SEAL_SEED.to_vec(),
                pkcs8(&install.keys.directory),
                rsa,
            ];
            let folder = programs();
            install.start(&folder, "edge-keyd", &keys).unwrap();
            install
                .ready(
                    "edge-keyd",
                    || UnixStream::connect(KEYD_SOCKET).is_ok(),
                    LIMIT,
                )
                .unwrap();
            start_spool(install);
        }

        fn start_spool(install: &mut Install) {
            install.start(&programs(), "edge-spool", &[]).unwrap();
            install
                .ready(
                    "edge-spool",
                    || UnixStream::connect(SPOOL_SOCKET).is_ok(),
                    LIMIT,
                )
                .unwrap();
        }

        fn start_smtpd(install: &mut Install) {
            install.start(&programs(), "edge-smtpd", &[]).unwrap();
            let listens = || TcpStream::connect(("127.0.0.1", PORT)).is_ok();
            install.ready("edge-smtpd", listens, LIMIT).unwrap();
        }

        /// A start that has to end at a line of its own, with the port free.
        fn does_not_start(install: &mut Install, line: &str) {
            let before = install.log("edge-smtpd").map_or(0, |log| log.len());
            install.start(&programs(), "edge-smtpd", &[]).unwrap();
            let status = install.ended("edge-smtpd", LIMIT).unwrap();
            let log = install.log("edge-smtpd").unwrap().split_off(before);
            assert_eq!(status.code(), Some(1), "{log}");
            assert!(
                log.contains(&format!(" message=\"{line}\"")),
                "{line}: {log}"
            );
            drop(std::net::TcpListener::bind(("127.0.0.1", PORT)).unwrap());
        }

        struct Smtp<S>(BufReader<S>);

        impl<S: Read + Write> Smtp<S> {
            /// The whole reply.
            fn reply(&mut self) -> io::Result<String> {
                let mut reply = String::new();
                loop {
                    let start = reply.len();
                    if self.0.read_line(&mut reply)? == 0 {
                        return Err(io::ErrorKind::UnexpectedEof.into());
                    }
                    if reply.as_bytes().get(start + 3) != Some(&b'-') {
                        return Ok(reply);
                    }
                }
            }

            fn say(&mut self, bytes: &[u8]) -> io::Result<String> {
                self.0.get_mut().write_all(bytes)?;
                self.0.get_mut().flush()?;
                self.reply()
            }
        }

        fn connect(address: &str) -> io::Result<Smtp<TcpStream>> {
            let stream = TcpStream::connect(address)?;
            stream.set_read_timeout(Some(Duration::from_mins(2)))?;
            stream.set_write_timeout(Some(Duration::from_mins(2)))?;
            let mut smtp = Smtp(BufReader::new(stream));
            assert!(smtp.reply()?.starts_with("220 "));
            Ok(smtp)
        }

        fn message(lines: usize) -> Vec<u8> {
            let mut text = format!(
                "From: <sender-t12c5b1@example.net>\r\nDate: Fri, 1 Jan 2027 00:00:00 +0000\r\n\
                 Message-ID: <{MARK}@example.net>\r\n\r\n{MARK}\r\n"
            )
            .into_bytes();
            text.extend(
                b"a".repeat(70)
                    .into_iter()
                    .chain(*b"\r\n")
                    .cycle()
                    .take(lines * 72),
            );
            text.extend(b".\r\n");
            text
        }

        /// The reply behind the end of the data, for `rcpt`.
        fn deliver(rcpt: &str, body: &[u8]) -> io::Result<String> {
            let mut smtp = connect(&format!("127.0.0.1:{PORT}"))?;
            smtp.say(b"EHLO client.example.net\r\n")?;
            smtp.say(b"MAIL FROM:<sender-t12c5b1@example.net>\r\n")?;
            let accepted = smtp.say(format!("RCPT TO:<{rcpt}>\r\n").as_bytes())?;
            if !accepted.starts_with("250 ") {
                return Ok(accepted);
            }
            assert!(smtp.say(b"DATA\r\n")?.starts_with("354 "));
            smtp.say(body)
        }

        fn files(folder: &str) -> BTreeSet<PathBuf> {
            fs::read_dir(folder)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .collect()
        }

        /// A record of `edge-spool` opened with the test key (the layout of `inkfold-spool`): the message.
        fn opened(record: &Path) -> Vec<u8> {
            let file = fs::read(record).unwrap();
            let header = usize::from(u16::from_be_bytes([file[4], file[5]]));
            // Magic and length, then version, delivery, account, routing, epoch and four lengths.
            let lens = &file[6 + header - 16..6 + header];
            let len = |at: usize| {
                u32::from_be_bytes(lens[at * 4..at * 4 + 4].try_into().unwrap()) as usize
            };
            let (pkesk, envelope, seipd) = (len(0), len(1), len(2));
            let start = 6 + header;
            let mut text = Vec::new();
            open_message(
                &file[start..start + pkesk],
                &file[start + pkesk + envelope..start + pkesk + envelope + seipd],
                &secret_key(),
                &mut text,
                &mut budget(),
            )
            .unwrap();
            text
        }

        fn has(text: &[u8], part: &str) -> bool {
            text.windows(part.len())
                .any(|window| window == part.as_bytes())
        }

        /// Test 1.
        #[test]
        #[ignore = "needs root, Linux and a machine that is thrown away"]
        fn inv_1_no_directory_another_installs_or_an_expired_one_is_no_listener() {
            programs();
            in_an_install(|install| {
                install.place(&configuration(
                    install,
                    3,
                    "127.0.0.1:2525",
                    "anna@example.org",
                ))?;
                let line = "no Directory, not listening";
                does_not_start(install, line);
                let mut other = install.id;
                other[15] ^= 1;
                put_directory(install, other, now(), &["anna"]);
                does_not_start(install, line);
                put_directory(install, install.id, now() - VALID_SECONDS - 60, &["anna"]);
                does_not_start(install, line);
                // A good one, and the same program listens.
                put_directory(install, install.id, now(), &["anna"]);
                start_smtpd(install);
                Ok(())
            })
            .unwrap();
        }

        /// Test 2.
        #[test]
        #[ignore = "needs root, Linux and a machine that is thrown away"]
        fn the_postmaster_domain_must_be_in_the_directory_and_a_missing_row_is_a_warning() {
            programs();
            in_an_install(|install| {
                install.plant("a postmaster", b"nobody-t12c5b1")?;
                install.place(&configuration(
                    install,
                    3,
                    "127.0.0.1:2525",
                    "anna@example.net",
                ))?;
                put_directory(install, install.id, now(), &["anna"]);
                does_not_start(
                    install,
                    "edge.postmaster is in no domain of the Directory, not listening",
                );

                let warned = " message=\"no row for edge.postmaster in the Directory\"";
                install.place(&configuration(
                    install,
                    4,
                    "127.0.0.1:2525",
                    "nobody-t12c5b1@example.org",
                ))?;
                start_smtpd(install);
                let log = install.log("edge-smtpd")?;
                assert!(log.contains(warned), "{log}");
                install.kill("edge-smtpd")?;

                // With a row, no warning.
                install.place(&configuration(
                    install,
                    5,
                    "127.0.0.1:2525",
                    "anna@example.org",
                ))?;
                let before = install.log("edge-smtpd")?.len();
                start_smtpd(install);
                let log = install.log("edge-smtpd")?.split_off(before);
                assert!(!log.contains(warned), "{log}");
                Ok(())
            })
            .unwrap();
        }

        /// Test 3: the real `edge-keyd`, `edge-spool` and `edge-smtpd`. Also card T12c5b1, deliverable 11 and test 9:
        /// the confined program takes a replaced Directory at the next look.
        #[test]
        #[ignore = "needs root, Linux and a machine that is thrown away"]
        fn inv_1_a_message_is_answered_250_once_its_record_is_on_the_disk() {
            programs();
            in_an_install(|install| {
                let port_25 = prepare(install, "127.0.0.1:2525", "anna@example.org");
                start_daemons(install, &port_25);
                fs::remove_file(format!("{KEYS}/{}", hex(&ALICE)))?;
                start_smtpd(install);
                let reply = deliver("anna@example.org", &message(1))?;
                assert_eq!(reply, "451 4.7.0\r\n");
                put_bundle(install);
                assert!(files(SPOOL_FOLDERS[2]).is_empty());
                let reply = deliver("anna@example.org", &message(10)).unwrap();
                assert!(
                    reply.starts_with("250 "),
                    "{reply}\n{}",
                    install.log("edge-smtpd")?
                );
                // The `250` is behind the commit, so the record is there now.
                let records = files(SPOOL_FOLDERS[2]);
                let [record] = &*records.into_iter().collect::<Vec<_>>() else {
                    panic!("not one record");
                };
                assert!(has(&opened(record), MARK));

                let reply = deliver("bob@example.org", &message(1)).unwrap();
                assert!(reply.starts_with("550 "), "{reply}");
                put_directory(
                    install,
                    install.id,
                    now() + 1,
                    &["anna", "postmaster", "bob"],
                );
                let end = Instant::now() + Duration::from_secs(30);
                loop {
                    let reply = deliver("bob@example.org", &message(1)).unwrap();
                    if reply.starts_with("250 ") {
                        break;
                    }
                    assert!(
                        Instant::now() < end,
                        "the new Directory is not taken: {reply}"
                    );
                    thread::sleep(Duration::from_millis(500));
                }
                Ok(())
            })
            .unwrap();
        }

        /// Test 4 (SCR-107, test 7, the half with both programs): both are killed at many moments of a large message.
        /// The moments are timed and not placed at each step of R5.
        #[test]
        #[ignore = "needs root, Linux and a machine that is thrown away"]
        fn inv_1_a_kill_at_any_moment_leaves_no_named_staging_file_and_no_250_without_a_record() {
            programs();
            in_an_install(|install| {
                let port_25 = prepare(install, "127.0.0.1:2525", "anna@example.org");
                start_daemons(install, &port_25);
                start_smtpd(install);
                let body = Arc::new(message(100_000));
                let started = Instant::now();
                let reply = deliver("anna@example.org", &body).unwrap();
                assert!(reply.starts_with("250 "), "{reply}");
                let whole = started.elapsed();
                let (mut answered, mut cut) = (0, 0);
                for moment in 1..=15u32 {
                    let before = files(SPOOL_FOLDERS[2]);
                    let (done, reply) = mpsc::channel();
                    let sent = Arc::clone(&body);
                    thread::spawn(move || done.send(deliver("anna@example.org", &sent)));
                    thread::sleep(whole * moment / 10);
                    install.kill("edge-smtpd")?;
                    install.kill("edge-spool")?;
                    let reply = reply.recv_timeout(Duration::from_mins(3)).unwrap();
                    let stored = reply.is_ok_and(|reply| reply.starts_with("250 "));
                    for file in files(SPOOL_FOLDERS[0]) {
                        assert_eq!(
                            fs::metadata(&file)?.len(),
                            0,
                            "a staged message with a name"
                        );
                    }
                    let new: Vec<_> = files(SPOOL_FOLDERS[2])
                        .difference(&before)
                        .cloned()
                        .collect();
                    assert!(new.len() <= 1);
                    if stored {
                        answered += 1;
                        let [record] = &*new else {
                            panic!("a 250 without a record, at moment {moment}");
                        };
                        assert!(has(&opened(record), MARK));
                    } else {
                        cut += 1;
                    }
                    // The sweep at the start.
                    start_spool(install);
                    assert!(files(SPOOL_FOLDERS[0]).is_empty(), "staging is not swept");
                    assert!(files(SPOOL_FOLDERS[1]).is_empty(), "tmp is not swept");
                    start_smtpd(install);
                }
                println!("{answered} answered 250, {cut} did not, of 15 kills");
                assert!(
                    answered > 0 && cut > 0,
                    "every kill on one side of the reply"
                );
                Ok(())
            })
            .unwrap();
        }

        #[derive(Debug)]
        struct OnlyThis(CertificateDer<'static>);

        impl ServerCertVerifier for OnlyThis {
            fn verify_server_cert(
                &self,
                end_entity: &CertificateDer<'_>,
                _: &[CertificateDer<'_>],
                _: &ServerName<'_>,
                _: &[u8],
                _: UnixTime,
            ) -> Result<ServerCertVerified, rustls::Error> {
                (end_entity == &self.0)
                    .then(ServerCertVerified::assertion)
                    .ok_or(rustls::Error::General("another leaf".into()))
            }
            fn verify_tls12_signature(
                &self,
                _: &[u8],
                _: &CertificateDer<'_>,
                _: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, rustls::Error> {
                Err(rustls::Error::General("TLS 1.2".into()))
            }
            fn verify_tls13_signature(
                &self,
                message: &[u8],
                cert: &CertificateDer<'_>,
                dss: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, rustls::Error> {
                let algorithms = default_provider().signature_verification_algorithms;
                verify_tls13_signature(message, cert, dss, &algorithms)
            }
            fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
                default_provider()
                    .signature_verification_algorithms
                    .supported_schemes()
            }
        }

        /// `STARTTLS`, then a handshake that takes exactly `leaf`, then a command inside it.
        fn starttls(leaf: &[u8]) -> Result<(), String> {
            let mut smtp = connect(&format!("127.0.0.1:{PORT}")).unwrap();
            smtp.say(b"EHLO client.example.net\r\n").unwrap();
            let go = smtp.say(b"STARTTLS\r\n").unwrap();
            assert!(go.starts_with("220 "), "{go}");
            let config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(OnlyThis(CertificateDer::from(
                    leaf.to_vec(),
                ))))
                .with_no_client_auth();
            let name = "mx.example.org".try_into().unwrap();
            let mut tls = ClientConnection::new(Arc::new(config), name).unwrap();
            let stream = smtp.0.get_mut();
            tls.complete_io(stream).map_err(|error| error.to_string())?;
            let mut secure = Smtp(BufReader::new(rustls::StreamOwned::new(
                tls,
                stream.try_clone().unwrap(),
            )));
            let reply = secure
                .say(b"EHLO client.example.net\r\n")
                .map_err(|error| error.to_string())?;
            assert!(reply.starts_with("250"), "{reply}");
            Ok(())
        }

        /// Card T12c2b, tests 11 and 12: the chain of the start is served, also after the file is replaced.
        #[test]
        #[ignore = "needs root, Linux and a machine that is thrown away"]
        fn a_handshake_takes_the_chain_of_the_start_also_after_the_file_is_replaced() {
            programs();
            in_an_install(|install| {
                let port_25 = prepare(install, "127.0.0.1:2525", "anna@example.org");
                start_daemons(install, &port_25);
                start_smtpd(install);
                starttls(&port_25.der).unwrap();
                let other = Port25::new();
                let path = format!("{CERTIFICATE}.new");
                fs::write(&path, pem("CERTIFICATE", &other.der))?;
                set_mode(&path, 0o644);
                fs::rename(&path, CERTIFICATE)?;
                starttls(&port_25.der).unwrap();
                assert!(starttls(&other.der).unwrap_err().contains("another leaf"));
                Ok(())
            })
            .unwrap();
        }

        /// Test 7 in the program: one line, however many handshakes fail, with nothing of the connection.
        #[test]
        #[ignore = "needs root, Linux and a machine that is thrown away"]
        fn inv_7_failed_handshakes_write_one_line() {
            programs();
            in_an_install(|install| {
                let port_25 = prepare(install, "127.0.0.1:2525", "anna@example.org");
                start_daemons(install, &port_25);
                start_smtpd(install);
                for _ in 0..3 {
                    let mut smtp = connect("127.0.0.1:2525")?;
                    smtp.say(b"EHLO client.example.net\r\n")?;
                    assert!(smtp.say(b"STARTTLS\r\n")?.starts_with("220 "));
                    smtp.0.get_mut().write_all(b"not a ClientHello\r\n")?;
                    let mut rest = Vec::new();
                    smtp.0.read_to_end(&mut rest)?;
                }
                let log = install.log("edge-smtpd")?;
                let lines: Vec<_> = log
                    .lines()
                    .filter(|line| line.contains("handshake"))
                    .collect();
                let [line] = &*lines else {
                    panic!("not one line: {lines:?}");
                };
                assert!(
                    line.ends_with("message=\"a TLS handshake failed\""),
                    "{line}"
                );
                Ok(())
            })
            .unwrap();
        }

        /// Test 8: `[::]` takes IPv6 alone, whatever the host's setting says.
        #[test]
        #[ignore = "needs root, Linux and a machine that is thrown away"]
        fn the_unspecified_ipv6_address_takes_no_ipv4() {
            programs();
            in_an_install(|install| {
                let port_25 = prepare(install, "[::]:2525", "anna@example.org");
                start_daemons(install, &port_25);
                install.start(&programs(), "edge-smtpd", &[])?;
                install.ready("edge-smtpd", || connect("[::1]:2525").is_ok(), LIMIT)?;
                let refused = TcpStream::connect("127.0.0.1:2525").unwrap_err();
                assert_eq!(refused.kind(), ErrorKind::ConnectionRefused);
                Ok(())
            })
            .unwrap();
        }
    }
}
