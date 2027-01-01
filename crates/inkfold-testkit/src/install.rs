//! A fresh test install with keys of its own, on the real paths, and the real programs in it (card T31a1).
//!
//! It makes and removes `/etc/inkfoldmail`, `/data` and four more ([`PLACES`]). So it runs only as root on Linux, with
//! [`THROWAWAY`] in the environment of the test, and only where none of them exists. **Never on a machine that is kept.**
//!
//! Every key is new in each run and disposable. **Not reviewed by a cryptographer.**

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, chown, fchown};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use std::{env, mem, process, thread};

use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::certificate;

/// The variable that the step of CI sets to `yes` for the test program. No program of the install gets it.
pub const THROWAWAY: &str = "T31A1_THROWAWAY_MACHINE";

/// How the folder of the logs begins, in the system's folder for temporary files.
pub const LOGS: &str = "inkfold-install-";

pub const ETC: &str = "/etc/inkfoldmail";
pub const MARKS: &str = "/var/lib/inkfoldmail";
pub const RUN: &str = "/run/inkfoldmail";
pub const SPOOL: &str = "/var/spool/inkfoldmail";
pub const DATA: &str = "/data";
/// The chain of port 25 (SCR-111), root's, which `edge-smtpd` reads at its start.
pub const CERTIFICATE: &str = "/var/lib/inkfoldmail/certificate/smtp.pem";
/// The login records (SCR-104): a folder of `vault-auth`, beside [`DATA`] and not in it.
pub const LOGINS: &str = "/auth";

/// What an install makes and removes.
pub const PLACES: [&str; 6] = [ETC, MARKS, RUN, SPOOL, DATA, LOGINS];

const SMTPD: u32 = 47_101;
const OUT: u32 = 47_102;
const KEYD: u32 = 47_104;
const SPOOLER: u32 = 47_105;
const CORE: u32 = 47_201;
const AUTH: u32 = 47_202;
/// The group of the operator, without a user (ruled by the CTO, 2026-12-30; `vault-core` has the same number).
const OPERATOR: u32 = 47_205;

/// The name of each binary and its user, whose group has the same number (`plan/status/T15g2.md`; SCR-074, part 3), in
/// the order of a start (B3.2).
pub const PROGRAMS: [(&str, u32); 9] = [
    ("edge-keyd", KEYD),
    ("edge-spool", SPOOLER),
    ("edge-smtpd", SMTPD),
    ("edge-out", OUT),
    ("edge-public", 47_106),
    ("edge-gate", 47_107),
    ("vault-auth", AUTH),
    ("vault-core", CORE),
    ("inkfoldmail-admin", 47_203),
];

/// Below [`PLACES`]: owner, group and mode (SCR-059, S1 and S2; SCR-064; SCR-102, decision 4; SCR-004, part b, K5).
const FOLDERS: [(&str, u32, u32, u32); 14] = [
    // The Directory: `edge-spool` writes it, `edge-smtpd` reads it (SCR-088, decision 7).
    ("/var/lib/inkfoldmail/routes", SPOOLER, SMTPD, 0o710),
    // The keys that `edge-spool` seals to (SCR-004, part b, K5).
    ("/var/lib/inkfoldmail/keys", SPOOLER, SMTPD, 0o710),
    ("/run/inkfoldmail/spool-smtpd", SPOOLER, SMTPD, 0o710),
    ("/run/inkfoldmail/keyd-smtpd", KEYD, SMTPD, 0o710),
    ("/run/inkfoldmail/keyd-out", KEYD, OUT, 0o710),
    ("/run/inkfoldmail/keyd-spool", KEYD, SPOOLER, 0o710),
    ("/run/inkfoldmail/spool-out", SPOOLER, OUT, 0o710),
    ("/run/inkfoldmail/auth-core", AUTH, CORE, 0o710),
    ("/run/inkfoldmail/vault-health", CORE, OPERATOR, 0o710),
    // `edge-spool` makes none of the three (cards T31a2 and T15l2).
    ("/var/spool/inkfoldmail/tmp", SPOOLER, SPOOLER, 0o700),
    ("/var/spool/inkfoldmail/ready", SPOOLER, SPOOLER, 0o700),
    ("/var/spool/inkfoldmail/staging", SPOOLER, SPOOLER, 0o700),
    ("/data/accounts", CORE, CORE, 0o700),
    ("/data/snapshots", CORE, CORE, 0o700),
];

/// How often a program is asked whether it is ready or has ended.
const AGAIN: Duration = Duration::from_millis(10);

/// How long a program may take to read its keys, and to be gone after it was killed.
const AT_MOST: Duration = Duration::from_secs(10);

/// SIGKILL, the only signal that the harness ends a program with.
const KILLED: i32 = 9;

/// The key of the listener for clients of every test install, the second item of `vault-core`'s standard input (SCR-112):
/// ECDSA P-256 in PKCS #8 with its public point. **Test key, never used elsewhere:** it is published, the one exception
/// to new keys in each run. Its certificate is `client.certificate`.
pub const CLIENT_KEY: &[u8; 138] =
    b"\x30\x81\x87\x02\x01\x00\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\
    \xce\x3d\x03\x01\x07\x04\x6d\x30\x6b\x02\x01\x01\x04\x20\x7c\x43\x6e\x39\xe2\x27\xbe\x9e\
    \xd9\x9c\xbb\x9d\xab\x4b\x15\xb0\xca\x18\x84\x56\xd9\xd9\xb5\x15\x51\x00\x42\xe9\x90\x38\
    \xdf\x7b\xa1\x44\x03\x42\x00\x04\x37\xe7\x66\xda\x2f\x6a\xe1\x55\x95\x81\x4a\xdf\xe1\x3a\
    \x67\x3d\x39\x45\xfd\x37\x93\xc9\x64\x62\x49\x25\x26\xac\xbd\x0a\x57\x78\xcd\x70\x4a\x7f\
    \x55\xf1\x5c\x86\x27\xca\x38\x0e\x21\x5f\xee\x15\x87\x22\x53\x3c\xc2\xb0\x2d\xeb\x40\xa0\
    \xa9\xe9\x93\x1f\x33\xc8";

/// The private keys of an install that its configuration, or its certificate file, has the public halves of. **They are disposable:** made anew in
/// each run, in no file, and gone with the test. So they are outside the rule that a secret is wiped (the CTO,
/// 2026-12-30). A key that is kept for longer than one test has no place here.
pub struct DisposableKeys {
    /// Signs the configuration.
    pub owner: SigningKey,
    /// Signs the Directory (SCR-088).
    pub directory: SigningKey,
    pub edge_link: SigningKey,
    pub vault_link: SigningKey,
    /// The key of port 25, which `edge-keyd` gets. Its certificate is in [`CERTIFICATE`].
    pub port_25: SigningKey,
}

impl DisposableKeys {
    /// New ones, for one test, from the system's random source.
    ///
    /// # Errors
    /// When that cannot be read.
    pub fn random() -> io::Result<Self> {
        let key = || Ok::<_, io::Error>(SigningKey::from_bytes(&random()?));
        Ok(Self {
            owner: key()?,
            directory: key()?,
            edge_link: key()?,
            vault_link: key()?,
            port_25: key()?,
        })
    }

    /// A signed configuration with every table. All addresses are of this host, and no port is below 1024, so no
    /// program needs a capability.
    #[must_use]
    pub fn configuration(&self, version: u64, install_id: [u8; 16]) -> Vec<u8> {
        let public = |key: &SigningKey| hex(key.verifying_key().as_bytes());
        let shown = |key: &SigningKey| hex(&ed25519_certificate(key));
        // The head of the `SubjectPublicKeyInfo` of a P-256 key (RFC 5480), before the public point of 65 bytes.
        let head = [
            0x30, 0x59, 0x30, 0x13, 6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1, 6, 8, 0x2a, 0x86,
            0x48, 0xce, 0x3d, 3, 1, 7, 3, 0x42, 0,
        ];
        let client = [&head[..], &CLIENT_KEY[73..]].concat();
        let toml = format!(
            r#"version = {version}
install_id = "{id}"
accounts = 2
access = "tailnet"
[edge]
host_name = "mx.example.org"
smtp_listen = "127.0.0.1:2525"
resolver = "127.0.0.1:5353"
postmaster = "{postmaster}@example.org"
[vault]
directory_key = "{directory}"
[[dkim]]
domain = "example.org"
ed25519_selector = "e1"
rsa_selector = "r1"
[link]
vault = "127.0.0.1:7443"
vault_certificate = "{vault}"
edge_certificates = ["{edge}"]
[client]
listen = "127.0.0.1:8444"
api_name = "mail-api.example.org"
certificate = "{client}"
[public]
gate_listen = "127.0.0.1:8443"
pages_listen = "127.0.0.1:8080"
"#,
            id = hex(&install_id),
            postmaster = postmaster(install_id),
            directory = public(&self.directory),
            vault = shown(&self.vault_link),
            edge = shown(&self.edge_link),
            client = hex(&certificate(&client, ["200101000000Z", "20990101000000Z"])),
        );
        signed(&self.owner, &toml)
    }
}

fn ed25519_certificate(key: &SigningKey) -> Vec<u8> {
    // `SubjectPublicKeyInfo` of an Ed25519 key (RFC 8410, 4).
    let head = [0x30, 0x2a, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 3, 0x21, 0];
    let spki = [&head[..], key.verifying_key().as_bytes()].concat();
    certificate(&spki, ["200101000000Z", "20990101000000Z"])
}

/// One certificate as PEM (RFC 7468), with the base64 of RFC 4648, 4.
fn pem(der: &[u8]) -> String {
    const DIGITS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::from("-----BEGIN CERTIFICATE-----\n");
    // 48 bytes make a line of 64 digits.
    for line in der.chunks(48) {
        for part in line.chunks(3) {
            let mut three = [0; 3];
            three[..part.len()].copy_from_slice(part);
            let bits = u32::from_be_bytes([0, three[0], three[1], three[2]]);
            for place in 0..4 {
                let digit = DIGITS[(bits >> (18 - 6 * place) & 63) as usize];
                text.push(if place <= part.len() {
                    char::from(digit)
                } else {
                    '='
                });
            }
        }
        text.push('\n');
    }
    text + "-----END CERTIFICATE-----\n"
}

/// The file of SCR-033, decisions 2 and 4: the signature, then the text.
#[must_use]
pub fn signed(owner: &SigningKey, toml: &str) -> Vec<u8> {
    let length = (toml.len() as u64).to_be_bytes();
    let message = [b"inkfoldmail/v1/sig/config", &length[..], toml.as_bytes()].concat();
    [&owner.sign(&message).to_bytes()[..], toml.as_bytes()].concat()
}

/// The mark of a program that has accepted `file` (SCR-033, decision 6).
#[must_use]
pub fn mark(version: u64, file: &[u8]) -> Vec<u8> {
    [&version.to_be_bytes()[..], &Sha256::digest(file)].concat()
}

/// PKCS#8 of an Ed25519 key (RFC 8410, 7): the form in which a daemon of a test install gets it.
#[must_use]
pub fn pkcs8(key: &SigningKey) -> Vec<u8> {
    let head = [
        0x30, 0x2e, 2, 1, 0, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 4, 0x22, 4, 0x20,
    ];
    [&head[..], key.as_bytes()].concat()
}

/// What a daemon reads on standard input (SCR-074, part 2, rule 6). Its limits are the daemon's to hold.
///
/// # Errors
/// When an item is longer than its length can say.
pub fn items(list: &[Vec<u8>]) -> io::Result<Vec<u8>> {
    let mut all = Vec::new();
    frame_items(&mut all, list.iter().map(Vec::as_slice))?;
    Ok(all)
}

fn frame_items<'a>(all: &mut Vec<u8>, list: impl Iterator<Item = &'a [u8]>) -> io::Result<()> {
    for item in list {
        let length = u32::try_from(item.len()).map_err(io::Error::other)?;
        all.extend(length.to_be_bytes());
        all.extend(item);
    }
    Ok(())
}

/// Whether `bytes` has `part` in it. The search for the marker of a test build is this one too, as in `xtask`.
#[must_use]
pub fn contains(bytes: &[u8], part: &[u8]) -> bool {
    part.is_empty() || bytes.windows(part.len()).any(|window| window == part)
}

/// Makes an install, gives it to `test`, and takes it down again: also when `test` fails or panics.
///
/// Then the log of every program is searched for what was planted (INV-7). When anything fails, the logs are printed.
///
/// # Errors
/// When this is not a machine to throw away or one of [`PLACES`] is there: then nothing was touched. When `test` fails,
/// when a program has ended that nobody waited for, when a planted text is in a log, or when something is not removed.
pub fn in_an_install(test: impl FnOnce(&mut Install) -> io::Result<()>) -> io::Result<()> {
    let mut install = Install::new()?;
    let result = test(&mut install).and_then(|()| install.all_still_run(stat_of));
    install.take_down(result)
}

pub struct Install {
    /// 12 zero bytes, which make it a test install's (SCR-033), and 4 random ones.
    pub id: [u8; 16],
    pub keys: DisposableKeys,
    made: Made,
    logs: PathBuf,
    running: BTreeMap<&'static str, Child>,
    /// What it is, and its bytes.
    planted: Probes,
}

impl Install {
    /// Version 2 lies in its place, and every mark is that of version 1. So the first start raises it.
    fn new() -> io::Result<Self> {
        let root = fs::metadata("/proc/self").is_ok_and(|own| own.uid() == 0);
        allowed(env::var_os(THROWAWAY).as_deref(), root)?;
        none_exists(&PLACES)?;

        let mut id = [0; 16];
        id[12..].copy_from_slice(&random::<4>()?);
        let logs = env::temp_dir().join(format!("{LOGS}{}", process::id()));
        let keys = DisposableKeys::random()?;
        // From here on a failure takes down what was made.
        let mut install = Self {
            id,
            planted: planted(&keys, id),
            keys,
            made: Made::default(),
            logs,
            running: BTreeMap::new(),
        };
        install.made.folder(&install.logs, 0, 0, 0o700)?;
        for (place, owner, mode) in [
            (ETC, 0, 0o755),
            (MARKS, 0, 0o755),
            (RUN, 0, 0o755),
            (SPOOL, SPOOLER, 0o700),
            (DATA, CORE, 0o755),
            // SCR-104, change 4.
            (LOGINS, AUTH, 0o700),
        ] {
            install.made.folder(Path::new(place), owner, owner, mode)?;
        }
        for (path, owner, group, mode) in FOLDERS {
            folder(Path::new(path), owner, group, mode)?;
        }
        let certificates = Path::new(CERTIFICATE).with_file_name("");
        folder(&certificates, 0, 0, 0o755)?;
        fs::write(
            CERTIFICATE,
            pem(&ed25519_certificate(&install.keys.port_25)),
        )?;
        belongs(Path::new(CERTIFICATE), 0, 0, 0o644)?;
        write("owner-key", install.keys.owner.verifying_key().to_bytes())?;
        write("install-id", id)?;
        install.place(&install.keys.configuration(2, id))?;
        let first = mark(1, &install.keys.configuration(1, id));
        for (name, user) in PROGRAMS {
            folder(&Path::new(MARKS).join(name), user, user, 0o700)?;
            install.set_mark(name, &first)?;
        }
        Ok(install)
    }

    /// Puts `file` in the place of the configuration.
    ///
    /// # Errors
    /// When it cannot be written.
    pub fn place(&self, file: &[u8]) -> io::Result<()> {
        write("config", file)
    }

    /// # Errors
    /// When there is no such program, or the mark cannot be written.
    pub fn set_mark(&self, name: &str, mark: &[u8]) -> io::Result<()> {
        let user = user_of(name)?;
        // The folder is the program's.
        new_file(&mark_of(name), mark, user, user)
    }

    /// From now on no log may have `bytes` in it. `what` is said when one has.
    ///
    /// # Errors
    /// When `bytes` is empty, which every log has.
    pub fn plant(&mut self, what: &'static str, bytes: &[u8]) -> io::Result<()> {
        self.planted.add(what, bytes, false)
    }

    /// Checks private bytes in logs and masks them in any failure output.
    ///
    /// # Errors
    /// When `bytes` is empty.
    pub fn plant_private(&mut self, what: &'static str, bytes: &[u8]) -> io::Result<()> {
        self.planted.add(what, bytes, true)
    }

    /// Starts `folder/name` as its user, with an empty environment and no argument, and gives it `keys` on standard input,
    /// which is then closed. Gives the id of the process.
    ///
    /// # Errors
    /// When it does not start, runs already, or does not read its keys within 10 seconds.
    pub fn start(&mut self, folder: &Path, name: &str, keys: &[Vec<u8>]) -> io::Result<u32> {
        self.start_with(folder, name, keys.iter().map(Vec::as_slice))
    }

    /// Starts a program using borrowed startup items, with only a wiped owned copy of the frame.
    ///
    /// # Errors
    /// As [`Self::start`].
    pub fn start_borrowed(&mut self, folder: &Path, name: &str, keys: &[&[u8]]) -> io::Result<u32> {
        self.start_with(folder, name, keys.iter().copied())
    }

    fn start_with<'a>(
        &mut self,
        folder: &Path,
        name: &str,
        keys: impl Iterator<Item = &'a [u8]> + Clone,
    ) -> io::Result<u32> {
        let (name, user) = find(name)?;
        if self.running.contains_key(name) {
            return Err(io::Error::other(format!("{name} runs already")));
        }
        let bytes = keys.clone().try_fold(0_usize, |sum, item| {
            u32::try_from(item.len()).map_err(io::Error::other)?;
            sum.checked_add(4)
                .and_then(|sum| sum.checked_add(item.len()))
                .ok_or_else(|| io::Error::other("startup input is too long"))
        })?;
        let mut input = Zeroizing::new(Vec::with_capacity(bytes));
        frame_items(&mut input, keys)?;
        // A file and no pipe: nobody has to read while the program writes.
        let log = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(self.logs.join(name))?;
        let mut child = Command::new(folder.join(name))
            .env_clear()
            .current_dir("/")
            .uid(user)
            .gid(user)
            .stdin(Stdio::piped())
            .stdout(log.try_clone()?)
            .stderr(log)
            .spawn()?;
        let stdin = child.stdin.take();
        let process = child.id();
        // Before anything else can fail, so that it is ended.
        self.running.insert(name, child);
        if let Some(stdin) = stdin {
            give(name, stdin, input, AT_MOST)?;
        }
        Ok(process)
    }

    /// Starts each program of `list` with its keys, in the order of B3.2, the next one when `answers` says yes for the one
    /// before. Gives the names and the processes in that order.
    ///
    /// # Errors
    /// As [`Self::start`] and [`Self::ready`].
    pub fn start_all(
        &mut self,
        folder: &Path,
        list: &[(&str, Vec<Vec<u8>>)],
        answers: impl Fn(&str) -> bool,
        limit: Duration,
    ) -> io::Result<Vec<(&'static str, u32)>> {
        for (name, _) in list {
            find(name)?;
        }
        let mut started = Vec::new();
        for (name, _) in PROGRAMS {
            for (_, keys) in list.iter().filter(|(listed, _)| *listed == name) {
                started.push((name, self.start(folder, name, keys)?));
                self.ready(name, || answers(name), limit)?;
            }
        }
        Ok(started)
    }

    /// Asks again and again until `answers` says yes: its socket answers.
    ///
    /// `limit` is looked at between two questions, so **`answers` needs a limit of its own:** a program may take a
    /// connection and say nothing.
    ///
    /// # Errors
    /// When the program ends first, or `limit` is over.
    pub fn ready(
        &mut self,
        name: &str,
        answers: impl Fn() -> bool,
        limit: Duration,
    ) -> io::Result<()> {
        let since = Instant::now();
        loop {
            if let Some(status) = self.child(name)?.try_wait()? {
                return Err(io::Error::other(format!(
                    "{name} ended and was not ready: {status}"
                )));
            }
            if answers() {
                return Ok(());
            }
            again(name, since, limit)?;
        }
    }

    /// Waits until the program ends by itself.
    ///
    /// # Errors
    /// When it does not run, or `limit` is over.
    pub fn ended(&mut self, name: &str, limit: Duration) -> io::Result<ExitStatus> {
        let since = Instant::now();
        loop {
            if let Some(status) = self.child(name)?.try_wait()? {
                self.running.remove(name);
                return Ok(status);
            }
            again(name, since, limit)?;
        }
    }

    /// Ends the program at once, as a crash would.
    ///
    /// # Errors
    /// When it does not run or cannot be ended.
    pub fn kill(&mut self, name: &str) -> io::Result<ExitStatus> {
        let status = end(name, self.child(name)?)?;
        self.running.remove(name);
        Ok(status)
    }

    /// Everything that the program has written in this install, also before it was started again.
    ///
    /// # Errors
    /// When it was never started.
    pub fn log(&self, name: &str) -> io::Result<String> {
        let log = fs::read(self.logs.join(name))?;
        Ok(String::from_utf8_lossy(&log).into_owned())
    }

    fn child(&mut self, name: &str) -> io::Result<&mut Child> {
        let child = self.running.get_mut(name);
        child.ok_or_else(|| io::Error::other(format!("{name} does not run")))
    }

    /// `stat` is [`stat_of`], or lines of a test.
    fn all_still_run(
        &mut self,
        stat: impl Fn(u32) -> io::Result<Option<String>>,
    ) -> io::Result<()> {
        for (name, child) in &mut self.running {
            if let Some(status) = child.try_wait()? {
                return Err(io::Error::other(format!("{name} ended alone: {status}")));
            }
            // The main thread may have ended while the program's end is not yet reported here.
            let ended = match stat(child.id()) {
                Ok(None) => false,
                Ok(Some(line)) => main_thread_ended(&line).ok_or_else(|| {
                    io::Error::other(format!("{name}: no state in its stat file"))
                })?,
                // The directory of a process is there until its end is collected. Without it the program is gone.
                Err(error) if error.kind() == ErrorKind::NotFound => true,
                Err(error) => return Err(error),
            };
            if ended {
                let why = format!("{name} ended alone: its main thread has ended");
                return Err(io::Error::other(why));
            }
        }
        Ok(())
    }

    /// The first failure is the answer, and every step is done whatever failed before it.
    fn take_down(&mut self, result: io::Result<()>) -> io::Result<()> {
        self.take_down_by(result, |_, child| child.kill())
    }

    /// `kill` is [`Child::kill`], or one of a test that looks at the order.
    fn take_down_by(
        &mut self,
        mut result: io::Result<()>,
        mut kill: impl FnMut(&str, &mut Child) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut ended = callers_first(mem::take(&mut self.running));
        // First every program is killed, so that none sees its peer gone while it runs. Then every end is collected.
        for (name, child) in &mut ended {
            result = result.and(kill(name, child));
        }
        for (name, child) in &mut ended {
            result = result.and(collected(name, child).and_then(|status| {
                if status.signal() == Some(KILLED) {
                    return Ok(());
                }
                // It ended before the harness ended it.
                Err(io::Error::other(format!("{name} ended alone: {status}")))
            }));
        }
        if result.is_ok() {
            result = self.searched();
        }
        if result.is_err() {
            self.show_logs();
        }
        result.and(self.made.remove())
    }

    fn searched(&self) -> io::Result<()> {
        for entry in fs::read_dir(&self.logs)? {
            let entry = entry?;
            let log = Zeroizing::new(fs::read(entry.path())?);
            for (what, bytes) in self.planted.iter() {
                if contains(&log, bytes) {
                    let name = entry.file_name();
                    let why = format!("INV-7: {what} is in the log of {}", name.display());
                    return Err(io::Error::other(why));
                }
            }
        }
        Ok(())
    }

    fn diagnostic_log(&self, name: &str) -> io::Result<Zeroizing<String>> {
        let mut log = Zeroizing::new(fs::read(self.logs.join(name))?);
        self.planted.mask_private(&mut log);
        Ok(Zeroizing::new(String::from_utf8_lossy(&log).into_owned()))
    }

    fn show_logs(&self) {
        for (name, _) in PROGRAMS {
            if let Ok(log) = self.diagnostic_log(name) {
                eprintln!("--- the log of {name}\n{}", log.as_str());
            }
        }
    }
}

/// After a panic, or when the install was made in part.
impl Drop for Install {
    fn drop(&mut self) {
        if self.made.0.is_empty() {
            return;
        }
        if let Err(error) =
            self.take_down(Err(io::Error::other("the test did not come to its end")))
        {
            eprintln!("the install is taken down: {error}");
        }
    }
}

/// The folders that this run made, and so the only ones that it may remove.
#[derive(Default)]
struct Made(Vec<PathBuf>);

impl Made {
    fn folder(&mut self, path: &Path, owner: u32, group: u32, mode: u32) -> io::Result<()> {
        // Fails if anything is there, a link too.
        fs::create_dir(path)?;
        self.0.push(path.into());
        belongs(path, owner, group, mode)
    }

    /// Tries all of them, and gives the first failure.
    fn remove(&mut self) -> io::Result<()> {
        let mut result = Ok(());
        for path in self.0.drain(..) {
            result = result.and(fs::remove_dir_all(path));
        }
        result
    }
}

/// `variable` is the value of [`THROWAWAY`].
fn allowed(variable: Option<&OsStr>, root: bool) -> io::Result<()> {
    if variable != Some(OsStr::new("yes")) {
        let why = format!("{THROWAWAY} is not set: this machine may be one that is kept");
        return Err(io::Error::new(ErrorKind::PermissionDenied, why));
    }
    if !root {
        let why = "a test install needs root on Linux";
        return Err(io::Error::new(ErrorKind::PermissionDenied, why));
    }
    Ok(())
}

fn none_exists(places: &[&str]) -> io::Result<()> {
    for place in places {
        match fs::symlink_metadata(place) {
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error),
            Ok(_) => {
                let why = format!("{place} exists: this machine has an install");
                return Err(io::Error::new(ErrorKind::AlreadyExists, why));
            }
        }
    }
    Ok(())
}

/// Below a folder that [`Made`] has.
fn folder(path: &Path, owner: u32, group: u32, mode: u32) -> io::Result<()> {
    fs::create_dir(path)?;
    belongs(path, owner, group, mode)
}

/// The mode comes last and explicitly, so that no `umask` counts.
fn belongs(path: &Path, owner: u32, group: u32, mode: u32) -> io::Result<()> {
    chown(path, Some(owner), Some(group))?;
    fs::set_permissions(path, Permissions::from_mode(mode))
}

/// One of the three files of the host.
fn write(name: &str, bytes: impl AsRef<[u8]>) -> io::Result<()> {
    let path = Path::new(ETC).join(name);
    fs::write(&path, bytes)?;
    belongs(&path, 0, 0, 0o644)
}

/// A new file of mode 0600 in the place of whatever is at `path`, so that a link there is never followed.
fn new_file(path: &Path, bytes: &[u8], owner: u32, group: u32) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    // Nothing that is there is opened, and owner and mode go through the open file, never by the path.
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(bytes)?;
    fchown(&file, Some(owner), Some(group))?;
    file.set_permissions(Permissions::from_mode(0o600))
}

/// Where the mark of the program lies.
#[must_use]
pub fn mark_of(name: &str) -> PathBuf {
    Path::new(MARKS).join(name).join("config-mark")
}

fn find(name: &str) -> io::Result<(&'static str, u32)> {
    let found = PROGRAMS.into_iter().find(|(known, _)| *known == name);
    found.ok_or_else(|| io::Error::other(format!("{name} is no program of an install")))
}

fn user_of(name: &str) -> io::Result<u32> {
    find(name).map(|(_, user)| user)
}

fn again(name: &str, since: Instant, limit: Duration) -> io::Result<()> {
    if since.elapsed() >= limit {
        let why = format!("{name}: {limit:?} are over");
        return Err(io::Error::new(ErrorKind::TimedOut, why));
    }
    thread::sleep(AGAIN);
    Ok(())
}

/// The `stat` file of a process. `None` where there is no such file for any process: not on Linux.
fn stat_of(process: u32) -> io::Result<Option<String>> {
    if !cfg!(target_os = "linux") {
        return Ok(None);
    }
    let stat = fs::read(format!("/proc/{process}/stat"))?;
    Ok(Some(String::from_utf8_lossy(&stat).into_owned()))
}

/// By the `stat` file of a program: state Z or X. The state follows the name, which stands in `()` and may have any text.
/// `None` when there is no state.
fn main_thread_ended(stat: &str) -> Option<bool> {
    let (_, after) = stat.rsplit_once(')')?;
    let state = after.split_whitespace().next()?;
    Some(matches!(state, "Z" | "X"))
}

/// In the reverse of the order of a start (B3.2): whoever calls goes before whoever answers. What has no place in that
/// order comes last, so that it is ended too.
fn callers_first(mut running: BTreeMap<&'static str, Child>) -> Vec<(&'static str, Child)> {
    let names = PROGRAMS.iter().rev();
    let mut all: Vec<_> = names
        .filter_map(|(name, _)| running.remove_entry(name))
        .collect();
    all.extend(running);
    all
}

/// By its process id, and no process that it started itself. One that has ended already gives how it did.
fn end(name: &str, child: &mut Child) -> io::Result<ExitStatus> {
    child.kill()?;
    collected(name, child)
}

/// How it ended, waited for no longer than [`AT_MOST`].
fn collected(name: &str, child: &mut Child) -> io::Result<ExitStatus> {
    let since = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        again(name, since, AT_MOST)?;
    }
}

/// Writes `input` and closes it. In a thread, because a program that does not read holds up whoever writes more than the
/// pipe has room for. Over the limit the thread stays, until the program is ended.
fn give(
    name: &str,
    mut stdin: impl Write + Send + 'static,
    input: impl AsRef<[u8]> + Send + 'static,
    limit: Duration,
) -> io::Result<()> {
    let (done, written) = mpsc::channel();
    thread::spawn(move || {
        let result = stdin.write_all(input.as_ref());
        drop(input);
        drop(stdin);
        // Nobody listens any more when the time was over.
        done.send(result).ok();
    });
    match written.recv_timeout(limit) {
        // It refused before it read its keys. Its end says so.
        Ok(Err(error)) if error.kind() == ErrorKind::BrokenPipe => Ok(()),
        Ok(result) => result,
        Err(_) => {
            let why = format!("{name} did not read its keys in {limit:?}");
            Err(io::Error::new(ErrorKind::TimedOut, why))
        }
    }
}

/// A log probe, including the ones that must also be masked in diagnostic output.
struct Probe {
    what: &'static str,
    bytes: Zeroizing<Vec<u8>>,
    private: bool,
}

#[derive(Default)]
struct Probes(Vec<Probe>);

impl Probes {
    fn add(&mut self, what: &'static str, bytes: &[u8], private: bool) -> io::Result<()> {
        if bytes.is_empty() {
            return Err(io::Error::other("nothing to plant"));
        }
        self.push(what, Zeroizing::new(bytes.to_vec()), private);
        Ok(())
    }

    fn push(&mut self, what: &'static str, bytes: Zeroizing<Vec<u8>>, private: bool) {
        self.0.push(Probe {
            what,
            bytes,
            private,
        });
    }

    fn iter(&self) -> impl Iterator<Item = (&'static str, &Vec<u8>)> {
        self.0.iter().map(|probe| (probe.what, &*probe.bytes))
    }

    fn mask_private(&self, log: &mut [u8]) {
        let mut masked = vec![false; log.len()];
        for probe in self.0.iter().filter(|probe| probe.private) {
            for (at, bytes) in log.windows(probe.bytes.len()).enumerate() {
                if bytes == probe.bytes.as_slice() {
                    masked[at..at + bytes.len()].fill(true);
                }
            }
        }
        for (byte, hide) in log.iter_mut().zip(masked) {
            if hide {
                *byte = b'*';
            }
        }
    }
}

/// What no log of an install may have: what it is, and its bytes.
fn planted(keys: &DisposableKeys, install_id: [u8; 16]) -> Probes {
    let mut all = Probes::default();
    all.push(
        "the postmaster",
        Zeroizing::new(postmaster(install_id).into_bytes()),
        false,
    );
    for (what, key) in [
        ("the owner's key", &keys.owner),
        ("the Directory's key", &keys.directory),
        ("the edge's key of the link", &keys.edge_link),
        ("the vault's key of the link", &keys.vault_link),
    ] {
        all.push(what, Zeroizing::new(key.as_bytes().to_vec()), false);
        all.push(
            what,
            Zeroizing::new(hex(key.as_bytes()).into_bytes()),
            false,
        );
    }
    // The private number, and the item that holds it, in the existing disposable-key witness.
    let number = &CLIENT_KEY[36..68];
    for bytes in [
        Zeroizing::new(number.to_vec()),
        Zeroizing::new(hex(number).into_bytes()),
        Zeroizing::new(CLIENT_KEY.to_vec()),
    ] {
        all.push("the key for clients", bytes, false);
    }
    all
}

/// The name before the `@`. Each install has its own, so a log that has it had it from the configuration.
fn postmaster(install_id: [u8; 16]) -> String {
    format!("planted-{}", hex(&install_id[12..]))
}

fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn hex(bytes: &[u8]) -> String {
    let digits = bytes.iter().map(|byte| format!("{byte:02x}"));
    digits.collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A folder of this test alone, in the system's folder for such things.
    fn own_folder(name: &str) -> PathBuf {
        let path = env::temp_dir().join(format!("t31a1-{name}-{}", process::id()));
        fs::create_dir(&path).unwrap();
        path
    }

    /// The certificate of [`CLIENT_KEY`], whose `SubjectPublicKeyInfo` stands in it, written out; `vault-core`'s tests
    /// hold the same bytes. Test key, never used elsewhere.
    const CLIENT_CERTIFICATE: &str = concat!(
        "3081fb3081aea003020102020101300506032b6570300f310d300b06035504030c04746573743020170d323030",
        "3130313030303030305a180f32303939303130313030303030305a300f310d300b06035504030c047465737430",
        "59301306072a8648ce3d020106082a8648ce3d0301070342000437e766da2f6ae15595814adfe13a673d3945fd",
        "3793c96462492526acbd0a5778cd704a7f55f15c8627ca380e215fee158722533cc2b02deb40a0a9e9931f33c8",
        "300506032b65700341000000000000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000",
    );

    /// SHA-256 of the whole item [`CLIENT_KEY`]; `vault-core`'s tests hold the same one, so both have the same key.
    const CLIENT_KEY_SHA256: &str = concat!(
        "bf545ed672805934d95a661341696fd3",
        "8076bcdcb3b8ada3dd4a4a810e488e9f"
    );

    #[test]
    fn the_listener_for_clients_is_tailnet_with_a_certificate_of_its_key_which_no_log_may_have() {
        let keys = DisposableKeys::random().unwrap();
        let mut id = [0; 16];
        id[12..].copy_from_slice(&[1, 2, 3, 4]);
        let file = keys.configuration(2, id);
        let owner = keys.owner.verifying_key().to_bytes();
        let first = mark(1, &keys.configuration(1, id));
        let verified = inkfold_config::load(&file, &owner, &id, &first).unwrap();
        assert_eq!(verified.access(), Ok(inkfold_config::Access::Tailnet));
        let shown = verified.client().unwrap().certificate.clone().unwrap();
        assert_eq!(hex(&shown), CLIENT_CERTIFICATE);
        assert_eq!(hex(&Sha256::digest(CLIENT_KEY)), CLIENT_KEY_SHA256);
        assert!(contains(&shown, &CLIENT_KEY[73..]));
        assert!(!contains(&shown, &CLIENT_KEY[36..68]));
        let planted = planted(&keys, id);
        let number = &CLIENT_KEY[36..68];
        for part in [number.to_vec(), hex(number).into(), CLIENT_KEY.to_vec()] {
            assert!(planted.iter().any(|(_, bytes)| *bytes == part));
        }
    }

    #[test]
    fn only_root_with_the_variable_may_make_an_install() {
        let yes = Some(OsStr::new("yes"));
        assert!(allowed(yes, true).is_ok());
        for (variable, root) in [
            (None, true),
            (Some(OsStr::new("")), true),
            (Some(OsStr::new("no")), true),
            (yes, false),
            (None, false),
        ] {
            let refused = allowed(variable, root).unwrap_err();
            assert_eq!(refused.kind(), ErrorKind::PermissionDenied);
        }
    }

    #[test]
    fn a_place_that_exists_is_refused_whatever_it_is() {
        let own = own_folder("exists");
        let [free, taken, link] = ["free", "taken", "link"].map(|name| own.join(name));
        fs::create_dir(&taken).unwrap();
        std::os::unix::fs::symlink("nowhere", &link).unwrap();
        let ask = |path: &Path| none_exists(&[free.to_str().unwrap(), path.to_str().unwrap()]);
        assert!(ask(&free).is_ok());
        for there in [&taken, &link] {
            assert_eq!(ask(there).unwrap_err().kind(), ErrorKind::AlreadyExists);
        }
        fs::remove_dir_all(own).unwrap();
    }

    #[test]
    fn only_what_this_run_made_is_removed() {
        let own = own_folder("made");
        let me = fs::metadata(&own).unwrap();
        let [new, old, link] = ["new", "old", "link"].map(|name| own.join(name));
        fs::create_dir(&old).unwrap();
        fs::write(old.join("mail"), "kept").unwrap();
        std::os::unix::fs::symlink(&old, &link).unwrap();

        let mut made = Made::default();
        made.folder(&new, me.uid(), me.gid(), 0o710).unwrap();
        assert_eq!(fs::metadata(&new).unwrap().mode() & 0o7777, 0o710);
        fs::write(new.join("file"), "x").unwrap();
        for there in [&old, &link] {
            let refused = made.folder(there, me.uid(), me.gid(), 0o700).unwrap_err();
            assert_eq!(refused.kind(), ErrorKind::AlreadyExists);
        }

        made.remove().unwrap();
        assert!(!new.exists());
        assert_eq!(fs::read(old.join("mail")).unwrap(), b"kept");
        assert!(link.is_symlink());
        fs::remove_dir_all(own).unwrap();
    }

    /// The path of a mark is in a folder that is the program's.
    #[test]
    fn a_new_file_takes_the_place_of_a_link_and_leaves_its_target_alone() {
        let own = own_folder("link");
        let me = fs::metadata(&own).unwrap();
        let [target, path] = ["target", "mark"].map(|name| own.join(name));
        fs::write(&target, "kept").unwrap();
        fs::set_permissions(&target, Permissions::from_mode(0o644)).unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();

        new_file(&path, b"new", me.uid(), me.gid()).unwrap();

        assert_eq!(fs::read(&target).unwrap(), b"kept");
        assert_eq!(fs::metadata(&target).unwrap().mode() & 0o7777, 0o644);
        let found = fs::symlink_metadata(&path).unwrap();
        assert!(found.is_file());
        assert_eq!(found.mode() & 0o7777, 0o600);
        assert_eq!(fs::read(&path).unwrap(), b"new");
        fs::remove_dir_all(own).unwrap();
    }

    // ---- The way down, without root: an install made by hand over a folder of the test, with other programs in it.

    fn by_hand(name: &str) -> (Install, PathBuf) {
        let own = own_folder(name);
        let me = fs::metadata(&own).unwrap();
        let keys = DisposableKeys::random().unwrap();
        let mut install = Install {
            id: [0; 16],
            planted: planted(&keys, [0; 16]),
            keys,
            made: Made::default(),
            logs: own.join("logs"),
            running: BTreeMap::new(),
        };
        let logs = install.logs.clone();
        install
            .made
            .folder(&logs, me.uid(), me.gid(), 0o700)
            .unwrap();
        (install, own)
    }

    fn runs(install: &mut Install, name: &'static str, command: &[&str]) -> u32 {
        let child = Command::new(command[0])
            .args(&command[1..])
            .stdin(Stdio::piped())
            .spawn();
        let child = child.unwrap();
        let process = child.id();
        install.running.insert(name, child);
        process
    }

    /// Also true of one that has ended and that nobody has waited for.
    fn is_there(process: u32) -> bool {
        let mut ask = Command::new("kill");
        ask.args(["-0", &process.to_string()]).stderr(Stdio::null());
        ask.status().unwrap().success()
    }

    #[test]
    fn what_is_dropped_ends_its_programs_and_removes_its_folders() {
        let (mut install, own) = by_hand("dropped");
        let processes =
            ["edge-gate", "vault-core"].map(|n| runs(&mut install, n, &["sleep", "60"]));
        assert!(processes.iter().all(|process| is_there(*process)));
        drop(install);
        assert!(!processes.iter().any(|process| is_there(*process)));
        // Empty, or this fails.
        fs::remove_dir(own).unwrap();
    }

    #[test]
    fn an_install_that_is_taken_down_ends_its_programs_and_keeps_the_first_failure() {
        let (mut install, own) = by_hand("down");
        let process = runs(&mut install, "edge-gate", &["sleep", "60"]);
        install.take_down(Ok(())).unwrap();
        assert!(!is_there(process));
        fs::remove_dir(own).unwrap();

        let (mut install, own) = by_hand("failed");
        let process = runs(&mut install, "edge-gate", &["sleep", "60"]);
        let result = install.take_down(Err(io::Error::other("the first")));
        assert_eq!(result.unwrap_err().to_string(), "the first");
        assert!(!is_there(process));
        fs::remove_dir(own).unwrap();
    }

    #[test]
    fn a_program_that_is_killed_is_gone_and_gives_how_it_ended() {
        use std::os::unix::process::ExitStatusExt;
        let (mut install, own) = by_hand("killed");
        let process = runs(&mut install, "edge-gate", &["sleep", "60"]);
        assert_eq!(install.kill("edge-gate").unwrap().signal(), Some(9));
        assert!(!is_there(process));
        assert!(install.kill("edge-gate").is_err());
        drop(install);
        fs::remove_dir(own).unwrap();
    }

    #[test]
    fn no_wait_goes_on_after_its_limit() {
        let (mut install, own) = by_hand("limits");
        runs(&mut install, "edge-gate", &["sleep", "60"]);
        let limit = Duration::from_millis(50);
        let since = Instant::now();
        let late = [
            install.ready("edge-gate", || false, limit),
            install.ended("edge-gate", limit).map(drop),
            // More than a pipe has room for. `sleep` reads nothing.
            give(
                "edge-gate",
                install.child("edge-gate").unwrap().stdin.take().unwrap(),
                vec![0; 1 << 20],
                limit,
            ),
        ];
        assert!(since.elapsed() < Duration::from_secs(3));
        for result in late {
            assert_eq!(result.unwrap_err().kind(), ErrorKind::TimedOut);
        }
        drop(install);
        fs::remove_dir(own).unwrap();
    }

    #[test]
    fn a_program_that_ends_alone_is_noticed_and_need_not_have_read_its_keys() {
        let (mut install, own) = by_hand("alone");
        runs(&mut install, "edge-gate", &["true"]);
        let child = install.child("edge-gate").unwrap();
        let stdin = child.stdin.take().unwrap();
        // The status is kept, so the harness still finds it.
        child.wait().unwrap();
        give("edge-gate", stdin, vec![0; 1 << 20], AT_MOST).unwrap();
        let ended = install.ready("edge-gate", || true, AT_MOST).unwrap_err();
        assert!(ended.to_string().contains("ended and was not ready"));
        let alone = install.all_still_run(stat_of).unwrap_err();
        assert!(alone.to_string().contains("ended alone"));
        drop(install);
        fs::remove_dir(own).unwrap();
    }

    #[test]
    fn the_state_of_the_main_thread_is_read_after_the_name() {
        for (stat, ended) in [
            ("7 (edge-gate) Z 1 7", Some(true)),
            ("7 (edge-gate) X 1 7", Some(true)),
            ("7 (a) S (b) Z 1", Some(true)),
            ("7 (edge-gate) S 1 7", Some(false)),
            ("7 (a) Z (b) R 1", Some(false)),
            ("7 (Z) S 1 Z", Some(false)),
            ("", None),
            ("7 (edge-gate)", None),
        ] {
            assert_eq!(main_thread_ended(stat), ended, "{stat}");
        }
    }

    /// The program runs all the time, so only the `stat` file can tell.
    #[test]
    fn a_program_whose_main_thread_has_ended_or_cannot_be_read_is_a_failure() {
        let (mut install, own) = by_hand("state");
        let process = runs(&mut install, "edge-gate", &["sleep", "60"]);
        let mut look = |stat: io::Result<Option<&str>>| {
            let stat = stat.map(|line| line.map(String::from));
            let stat = std::cell::Cell::new(Some(stat));
            install.all_still_run(|asked| {
                assert_eq!(asked, process);
                stat.take().unwrap()
            })
        };
        look(Ok(Some("7 (edge-gate) S 1 7"))).unwrap();
        look(Ok(None)).unwrap();
        for ended in [
            Ok(Some("7 (edge-gate) Z 1 7")),
            Err(ErrorKind::NotFound.into()),
        ] {
            let why = look(ended).unwrap_err().to_string();
            assert_eq!(why, "edge-gate ended alone: its main thread has ended");
        }
        let unread = look(Err(ErrorKind::PermissionDenied.into())).unwrap_err();
        assert_eq!(unread.kind(), ErrorKind::PermissionDenied);
        let empty = look(Ok(Some(""))).unwrap_err().to_string();
        assert_eq!(empty, "edge-gate: no state in its stat file");
        install.all_still_run(stat_of).unwrap();
        drop(install);
        fs::remove_dir(own).unwrap();
    }

    #[test]
    fn the_stat_file_is_read_on_linux_and_only_there() {
        let own = stat_of(process::id()).unwrap();
        assert_eq!(own.is_some(), cfg!(target_os = "linux"));
        if let Some(stat) = own {
            assert_eq!(main_thread_ended(&stat), Some(false));
            // No process has this number.
            let gone = stat_of(u32::MAX).unwrap_err();
            assert_eq!(gone.kind(), ErrorKind::NotFound);
        }
    }

    /// It ends after the last look and before the harness ends it: only its status can tell.
    #[test]
    fn a_program_that_ended_before_it_was_killed_fails_the_way_down() {
        for (command, how) in [
            ("exit 3", "exit status: 3"),
            ("exit 0", "exit status: 0"),
            ("kill -15 $$", "signal: 15 (SIGTERM)"),
        ] {
            let (mut install, own) = by_hand("before");
            runs(&mut install, "edge-gate", &["sh", "-c", command]);
            install.child("edge-gate").unwrap().wait().unwrap();
            let alone = install.take_down(Ok(())).unwrap_err().to_string();
            assert_eq!(alone, format!("edge-gate ended alone: {how}"));
            fs::remove_dir(own).unwrap();
        }
    }

    /// The second program ends with 0 when the first is gone, as a daemon whose peer goes does. The names are such that
    /// the order of the alphabet would end the one that answers first. It notices one by one only through the pause
    /// between two looks for an end, in which the caller ends; the test of the order below does not depend on that.
    #[test]
    fn a_program_that_ends_when_its_peer_is_gone_does_not_fail_the_way_down() {
        for _ in 0..20 {
            let (mut install, own) = by_hand("peer");
            let mut answers = Command::new("sleep")
                .arg("60")
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let calls = Command::new("cat")
                .stdin(Stdio::from(answers.stdout.take().unwrap()))
                .stdout(Stdio::null())
                .spawn()
                .unwrap();
            install.running.insert("edge-keyd", answers);
            install.running.insert("edge-smtpd", calls);
            install.take_down(Ok(())).unwrap();
            fs::remove_dir(own).unwrap();
        }
    }

    #[test]
    fn whoever_calls_is_killed_before_whoever_answers() {
        let running = [
            "a-stranger",
            "edge-keyd",
            "vault-core",
            "edge-smtpd",
            "edge-spool",
        ]
        .map(|name| (name, Command::new("true").spawn().unwrap()));
        let order: Vec<_> = callers_first(running.into())
            .into_iter()
            .map(|(name, mut child)| {
                child.wait().unwrap();
                name
            })
            .collect();
        assert_eq!(
            order,
            [
                "vault-core",
                "edge-smtpd",
                "edge-spool",
                "edge-keyd",
                "a-stranger"
            ]
        );
    }

    /// The order of the way down itself, without a wait: a process that has ended is there until its end is collected.
    #[test]
    fn the_way_down_kills_callers_first_and_all_before_it_collects_any_end() {
        let (mut install, own) = by_hand("order");
        for name in ["edge-keyd", "edge-smtpd", "vault-core"] {
            runs(&mut install, name, &["sleep", "60"]);
        }
        let mut killed = Vec::new();
        install
            .take_down_by(Ok(()), |name, child| {
                for (before, process) in &killed {
                    assert!(is_there(*process), "{before} was collected before {name}");
                }
                killed.push((name.to_owned(), child.id()));
                child.kill()
            })
            .unwrap();
        let order: Vec<_> = killed.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(order, ["vault-core", "edge-smtpd", "edge-keyd"]);
        fs::remove_dir(own).unwrap();
    }

    /// Written from SCR-104, changes 1 and 4.
    #[test]
    fn the_login_folder_is_a_place_of_its_own() {
        assert!(PLACES.contains(&"/auth"), "{PLACES:?}");
        assert!(FOLDERS.iter().all(|(path, ..)| *path != "/data/auth"));
    }

    #[test]
    fn private_log_probes_mask_overlaps_and_keep_legacy_diagnostics() {
        let (mut install, own) = by_hand("protected-log");
        install.plant("a public witness", b"diagnostic").unwrap();
        install
            .plant_private("the first private probe", b"abcd")
            .unwrap();
        install
            .plant_private("the second private probe", b"cdef")
            .unwrap();
        let log = install.logs.join("vault-auth");
        fs::write(log, b"diagnostic: \xffabcdef\nnext line\n").unwrap();
        assert_eq!(
            install.searched().unwrap_err().to_string(),
            "INV-7: a public witness is in the log of vault-auth"
        );
        assert_eq!(
            install.diagnostic_log("vault-auth").unwrap().as_str(),
            "diagnostic: \u{fffd}******\nnext line\n"
        );
        drop(install);
        fs::remove_dir(own).unwrap();
    }

    #[test]
    fn inv_7_each_key_is_found_in_a_log_raw_and_in_hex() {
        let (install, own) = by_hand("searched");
        let log = install.logs.join("edge-keyd");
        fs::write(&log, "a line\n").unwrap();
        install.searched().unwrap();
        let keys = &install.keys;
        for (what, key) in [
            ("the owner's key", &keys.owner),
            ("the Directory's key", &keys.directory),
            ("the edge's key of the link", &keys.edge_link),
            ("the vault's key of the link", &keys.vault_link),
        ] {
            for leaked in [key.to_bytes().to_vec(), hex(key.as_bytes()).into_bytes()] {
                fs::write(&log, [b"a line ", &leaked[..], b"\n"].concat()).unwrap();
                let why = install.searched().unwrap_err().to_string();
                assert_eq!(why, format!("INV-7: {what} is in the log of edge-keyd"));
            }
        }
        drop(install);
        fs::remove_dir(own).unwrap();
    }
}
