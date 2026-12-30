//! A fresh test install with keys of its own, on the real paths, and the real programs in it (card T31a1).
//!
//! It makes and removes `/etc/inkfoldmail`, `/data` and three more ([`PLACES`]). So it runs only as root on Linux, with
//! [`THROWAWAY`] in the environment of the test, and only where none of them exists. **Never on a machine that is kept.**
//!
//! Every key is new in each run and disposable. **Not reviewed by a cryptographer.**

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, chown};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};
use std::{env, mem, process, thread};

use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

use crate::certificate;

/// The variable that the step of CI sets to `yes` for the test program. No program of the install gets it.
pub const THROWAWAY: &str = "T31A1_THROWAWAY_MACHINE";

pub const ETC: &str = "/etc/inkfoldmail";
pub const MARKS: &str = "/var/lib/inkfoldmail";
pub const RUN: &str = "/run/inkfoldmail";
pub const SPOOL: &str = "/var/spool/inkfoldmail";
pub const DATA: &str = "/data";

/// What an install makes and removes.
pub const PLACES: [&str; 5] = [ETC, MARKS, RUN, SPOOL, DATA];

const SMTPD: u32 = 47_101;
const OUT: u32 = 47_102;
const KEYD: u32 = 47_104;
const SPOOLER: u32 = 47_105;
const CORE: u32 = 47_201;
const AUTH: u32 = 47_202;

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

/// Below [`PLACES`]: owner, group and mode (SCR-059, S1 and S2; SCR-064; SCR-102, decision 4).
const FOLDERS: [(&str, u32, u32, u32); 9] = [
    ("/run/inkfoldmail/spool-smtpd", SPOOLER, SMTPD, 0o710),
    ("/run/inkfoldmail/keyd-smtpd", KEYD, SMTPD, 0o710),
    ("/run/inkfoldmail/keyd-out", KEYD, OUT, 0o710),
    ("/run/inkfoldmail/keyd-spool", KEYD, SPOOLER, 0o710),
    ("/run/inkfoldmail/auth-core", AUTH, CORE, 0o710),
    // Its group is the operator's, and has no number yet.
    ("/run/inkfoldmail/vault-health", CORE, CORE, 0o710),
    ("/data/auth", AUTH, AUTH, 0o700),
    ("/data/accounts", CORE, CORE, 0o700),
    ("/data/snapshots", CORE, CORE, 0o700),
];

/// How often a program is asked whether it is ready or has ended.
const AGAIN: Duration = Duration::from_millis(10);

/// The private keys of an install that its configuration has the public halves of.
pub struct Keys {
    /// Signs the configuration.
    pub owner: SigningKey,
    /// Signs the Directory (SCR-088).
    pub directory: SigningKey,
    pub edge_link: SigningKey,
    pub vault_link: SigningKey,
}

impl Keys {
    /// # Errors
    /// When the system's random source cannot be read.
    pub fn random() -> io::Result<Self> {
        let key = || Ok::<_, io::Error>(SigningKey::from_bytes(&random()?));
        Ok(Self {
            owner: key()?,
            directory: key()?,
            edge_link: key()?,
            vault_link: key()?,
        })
    }

    /// A signed configuration with every table. All addresses are of this host, and no port is below 1024, so no
    /// program needs a capability.
    #[must_use]
    pub fn configuration(&self, version: u64, install_id: [u8; 16]) -> Vec<u8> {
        let public = |key: &SigningKey| hex(key.verifying_key().as_bytes());
        let shown = |key: &SigningKey| {
            // `SubjectPublicKeyInfo` of an Ed25519 key (RFC 8410, 4).
            let head = [0x30, 0x2a, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 3, 0x21, 0];
            let spki = [&head[..], key.verifying_key().as_bytes()].concat();
            hex(&certificate(&spki, ["200101000000Z", "20990101000000Z"]))
        };
        let toml = format!(
            r#"version = {version}
install_id = "{id}"
accounts = 2
access = "public"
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
[public]
gate_listen = "127.0.0.1:8443"
pages_listen = "127.0.0.1:8080"
"#,
            id = hex(&install_id),
            postmaster = postmaster(install_id),
            directory = public(&self.directory),
            vault = shown(&self.vault_link),
            edge = shown(&self.edge_link),
        );
        signed(&self.owner, &toml)
    }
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
    for item in list {
        let length = u32::try_from(item.len()).map_err(io::Error::other)?;
        all.extend(length.to_be_bytes());
        all.extend(item);
    }
    Ok(all)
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
    let result = test(&mut install).and_then(|()| install.all_still_run());
    install.take_down(result)
}

pub struct Install {
    /// 12 zero bytes, which make it a test install's (SCR-033), and 4 random ones.
    pub id: [u8; 16],
    pub keys: Keys,
    made: Made,
    logs: PathBuf,
    running: BTreeMap<&'static str, Child>,
    /// What it is, and its bytes.
    planted: Vec<(&'static str, Vec<u8>)>,
}

impl Install {
    /// Version 2 lies in its place, and every mark is that of version 1. So the first start raises it.
    fn new() -> io::Result<Self> {
        let root = fs::metadata("/proc/self").is_ok_and(|own| own.uid() == 0);
        allowed(env::var_os(THROWAWAY).as_deref(), root)?;
        none_exists(&PLACES)?;

        let mut id = [0; 16];
        id[12..].copy_from_slice(&random::<4>()?);
        let logs = env::temp_dir().join(format!("inkfold-install-{}", process::id()));
        // From here on a failure takes down what was made.
        let mut install = Self {
            id,
            keys: Keys::random()?,
            made: Made::default(),
            logs,
            running: BTreeMap::new(),
            planted: vec![("the postmaster", postmaster(id).into_bytes())],
        };
        let keys = &install.keys;
        for (what, key) in [
            ("the owner's key", &keys.owner),
            ("the Directory's key", &keys.directory),
            ("the edge's key of the link", &keys.edge_link),
            ("the vault's key of the link", &keys.vault_link),
        ] {
            install.planted.push((what, key.as_bytes().to_vec()));
            install.planted.push((what, hex(key.as_bytes()).into()));
        }

        install.made.folder(&install.logs, 0, 0, 0o700)?;
        for (place, owner, mode) in [
            (ETC, 0, 0o755),
            (MARKS, 0, 0o755),
            (RUN, 0, 0o755),
            (SPOOL, SPOOLER, 0o700),
            // `vault-auth` goes through it to its own folder.
            (DATA, CORE, 0o711),
        ] {
            install.made.folder(Path::new(place), owner, owner, mode)?;
        }
        for (path, owner, group, mode) in FOLDERS {
            folder(Path::new(path), owner, group, mode)?;
        }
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
        let path = mark_of(name);
        fs::write(&path, mark)?;
        chown(&path, Some(user), Some(user))?;
        fs::set_permissions(&path, Permissions::from_mode(0o600))
    }

    /// From now on no log may have `bytes` in it. `what` is said when one has.
    ///
    /// # Errors
    /// When `bytes` is empty, which every log has.
    pub fn plant(&mut self, what: &'static str, bytes: &[u8]) -> io::Result<()> {
        if bytes.is_empty() {
            return Err(io::Error::other("nothing to plant"));
        }
        self.planted.push((what, bytes.to_vec()));
        Ok(())
    }

    /// Starts `folder/name` as its user, with an empty environment and no argument, and gives it `keys` on standard input,
    /// which is then closed. Gives the id of the process.
    ///
    /// # Errors
    /// When it does not start, runs already, or takes no keys though it has not ended.
    pub fn start(&mut self, folder: &Path, name: &str, keys: &[Vec<u8>]) -> io::Result<u32> {
        let (name, user) = find(name)?;
        if self.running.contains_key(name) {
            return Err(io::Error::other(format!("{name} runs already")));
        }
        let input = items(keys)?;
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
        match stdin.map_or(Ok(()), |mut stdin| stdin.write_all(&input)) {
            // It refused before it read its keys. Its end says so.
            Err(error) if error.kind() == ErrorKind::BrokenPipe => {}
            written => written?,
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
        let status = end(self.child(name)?)?;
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

    fn all_still_run(&mut self) -> io::Result<()> {
        for (name, child) in &mut self.running {
            if let Some(status) = child.try_wait()? {
                return Err(io::Error::other(format!("{name} ended alone: {status}")));
            }
        }
        Ok(())
    }

    /// The first failure is the answer, and every step is done whatever failed before it.
    fn take_down(&mut self, mut result: io::Result<()>) -> io::Result<()> {
        for child in mem::take(&mut self.running).values_mut() {
            result = result.and(end(child).map(drop));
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
            let log = fs::read(entry.path())?;
            for (what, bytes) in &self.planted {
                if contains(&log, bytes) {
                    let name = entry.file_name();
                    let why = format!("INV-7: {what} is in the log of {}", name.display());
                    return Err(io::Error::other(why));
                }
            }
        }
        Ok(())
    }

    fn show_logs(&self) {
        for (name, _) in PROGRAMS {
            if let Ok(log) = self.log(name) {
                eprintln!("--- the log of {name}\n{log}");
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

/// By its process id. One that has ended already gives how it did.
fn end(child: &mut Child) -> io::Result<ExitStatus> {
    child.kill()?;
    child.wait()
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
}
