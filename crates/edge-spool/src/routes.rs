//! The Directory on the edge (card T15k; SCR-088, decisions 4, 5 and 7): [`Routes`] checks one that came over the link
//! and, if the edge takes it, replaces the file that `edge-smtpd` reads. A refused one changes nothing.
//!
//! The file is replaced and never written in place. **`dir_key` is in it and in every buffer that holds it**, so each is
//! `Zeroizing` and has all its room before it is filled. Test installs only (SCR-088, P3, P8, P9).

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use inkfold_obs::{Counter, MetricRefused, Registry, claim_carries_no_mail_data, metric};
use inkfold_signed::directory::{self, BUDGET, Decision, Directory, Refusal, decide};
use tokio::sync::Notify;
use tokio::task::spawn_blocking;
use tokio::time::Instant;
use zeroize::Zeroizing;

#[cfg(test)]
pub(crate) mod tests;

/// The file in the folder of the Directory, and the one that a new one is written into first (SCR-099, O2).
const NAME: &str = "directory";
const NEW: &str = "directory.new";
/// The folder is the only fence (SCR-088, decision 7).
const FILE_MODE: u32 = 0o644;
/// All twelve bits: `edge-spool` writes, the group of `edge-smtpd` passes through, nobody else gets in.
const FOLDER_MODE: u32 = 0o710;
/// At most one line in this time for each name of a refusal.
const QUIET: Duration = Duration::from_secs(60);

claim_carries_no_mail_data! {
    /// The name of a refusal, in the line and as the label of the counter: those of [`Refusal`], and three of the edge.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    pub enum Why {
        OverBudget,
        WrongLabel,
        TooShort,
        NotSigned,
        Malformed,
        OtherInstall,
        FromTheFuture,
        Older,
        Conflict,
        Expired,
        TooFarAhead,
        ClockUnreadable,
        StoredUnreadable,
        WriteFailed,
    }
}

impl From<Refusal> for Why {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::OverBudget => Self::OverBudget,
            Refusal::WrongLabel => Self::WrongLabel,
            Refusal::TooShort => Self::TooShort,
            Refusal::NotSigned => Self::NotSigned,
            Refusal::Malformed => Self::Malformed,
            Refusal::OtherInstall => Self::OtherInstall,
            Refusal::FromTheFuture => Self::FromTheFuture,
            Refusal::Older => Self::Older,
            Refusal::Conflict => Self::Conflict,
            Refusal::Expired => Self::Expired,
            Refusal::TooFarAhead => Self::TooFarAhead,
        }
    }
}

/// What the operator should hear. No address, HMAC, domain or key (INV-7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Notice {
    /// The file is replaced by the Directory of this version.
    Taken { version: u64 },
    /// Nothing is replaced, or for [`Why::WriteFailed`] nothing is known to be safe on the disk. `left_out` is how many
    /// of this name had no notice since the last one.
    Refused {
        why: Why,
        version: Option<u64>,
        left_out: u64,
    },
}

/// The one place in which a Directory waits for the worker. A newer one takes the older one's (KD-1).
#[derive(Default)]
pub struct Inbox {
    waiting: Mutex<Option<Zeroizing<Vec<u8>>>>,
    news: Notify,
}

impl Inbox {
    /// Does not block.
    pub fn put(&self, signed: &[u8]) {
        // All the room at once: a buffer that grows leaves `dir_key` in the old memory.
        let mut copy = Zeroizing::new(Vec::with_capacity(signed.len()));
        copy.extend_from_slice(signed);
        *lock(&self.waiting) = Some(copy);
        self.news.notify_one();
    }

    /// Waits for one. Dropping the wait loses nothing.
    pub async fn next(&self) -> Zeroizing<Vec<u8>> {
        loop {
            let news = self.news.notified();
            if let Some(waiting) = lock(&self.waiting).take() {
                return waiting;
            }
            news.await;
        }
    }
}

/// Nothing panics while one of these is locked.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What the checks ask of the machine. The tests choose it.
#[derive(Clone, Copy)]
pub struct Host {
    /// The time since 1970, or none. **Never zero in its place:** with that nothing expires.
    pub clock: fn() -> Option<Duration>,
    pub write: fn(&mut File, &[u8]) -> io::Result<()>,
    /// One read of the stored file.
    pub read: fn(&mut File, &mut [u8]) -> io::Result<usize>,
    /// The new file takes the place of the old one.
    pub rename: fn(&Path, &Path) -> io::Result<()>,
    /// For the new file and for the folder.
    pub sync: fn(&File) -> io::Result<()>,
}

pub const HOST: Host = Host {
    clock: || SystemTime::now().duration_since(UNIX_EPOCH).ok(),
    write: |file, bytes| file.write_all(bytes),
    read: |file, into| file.read(into),
    rename: |from, to| fs::rename(from, to),
    sync: File::sync_all,
};

/// Whether `folder` is a directory, no link, of `owner` and `group`, with exactly mode 0710. It is not repaired.
pub fn folder_is_right(folder: &Path, owner: u32, group: u32) -> bool {
    // Without a slash at the end, because `lstat` follows a link that has one.
    let folder: PathBuf = folder.components().collect();
    fs::symlink_metadata(folder).is_ok_and(|found| {
        found.is_dir()
            && found.uid() == owner
            && found.gid() == group
            && found.mode() & 0o7777 == FOLDER_MODE
    })
}

/// When the last notice of a name went out, and how many had none since.
struct Said {
    at: Instant,
    left_out: u64,
}

pub struct Routes {
    folder: PathBuf,
    /// `vault.directory_key`, a public key.
    key: [u8; 32],
    install_id: [u8; 16],
    host: Host,
    refused: Counter<1>,
    said: Mutex<BTreeMap<Why, Said>>,
    notice: Box<dyn Fn(Notice) + Send + Sync>,
}

impl Routes {
    /// `notice` must not block; any thread may call it.
    pub fn new(
        folder: PathBuf,
        key: [u8; 32],
        install_id: [u8; 16],
        host: Host,
        registry: &Registry,
        notice: impl Fn(Notice) + Send + Sync + 'static,
    ) -> Result<Self, MetricRefused> {
        let refused = registry.counter(metric!(
            "inkfoldmail_edge_directory_refused_total",
            "Directories that were not taken, or not safely stored.",
            ["refusal"]
        ))?;
        Ok(Self {
            folder,
            key,
            install_id,
            host,
            refused,
            said: Mutex::default(),
            notice: Box::new(notice),
        })
    }

    /// Checks one Directory and replaces the file if the edge takes it. Blocks.
    pub fn take(&self, new: Zeroizing<Vec<u8>>) {
        match self.judge(new) {
            Ok(Some(version)) => (self.notice)(Notice::Taken { version }),
            Ok(None) => {}
            Err((why, version)) => self.refuse(why, version),
        }
    }

    /// The version that was stored, or none if the file says the same already.
    fn judge(&self, new: Zeroizing<Vec<u8>>) -> Result<Option<u64>, (Why, Option<u64>)> {
        let mut budget = BUDGET;
        let new = directory::read(&self.key, new, &mut budget)
            .map_err(|refusal| (refusal.into(), None))?;
        let version = new.version();
        let failed = |why| (why, Some(version));
        let now = (self.host.clock)().ok_or_else(|| failed(Why::ClockUnreadable))?;
        let at_hand = self.stored().map_err(|_| failed(Why::StoredUnreadable))?;
        let decision = decide(new, at_hand.as_ref(), &self.install_id, now);
        match decision.map_err(|refusal| failed(refusal.into()))? {
            Decision::Same => Ok(None),
            Decision::Take(current) => {
                let container = current.directory().received();
                replace(&self.folder, NEW, NAME, container, &self.host)
                    .map_err(|_| failed(Why::WriteFailed))?;
                Ok(Some(version))
            }
        }
    }

    /// The one in the file. None if there is no file, or one that is no Directory under this key (KD-4). **An error if
    /// something lies there that cannot be read:** none in its place would let an older one in (KD-2).
    fn stored(&self) -> io::Result<Option<Directory>> {
        let path = self.folder.join(NAME);
        let found = match fs::symlink_metadata(&path) {
            Ok(found) => found,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        if !found.is_file() {
            return Err(ErrorKind::InvalidInput.into());
        }
        let mut file = File::open(&path)?;
        let opened = file.metadata()?;
        // No link was followed: what is open is what `lstat` saw.
        if (opened.dev(), opened.ino()) != (found.dev(), found.ino()) {
            return Err(ErrorKind::InvalidInput.into());
        }
        // One byte more than any Directory has, so that a longer file is refused and not cut.
        let mut bytes = Zeroizing::new(vec![0; BUDGET.bytes + 1]);
        let mut filled = 0;
        while let Some(room @ [_, ..]) = bytes.get_mut(filled..) {
            match (self.host.read)(&mut file, room) {
                Ok(0) => break,
                Ok(read) => filled += read,
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        bytes.truncate(filled);
        let mut budget = BUDGET;
        Ok(directory::read(&self.key, bytes, &mut budget).ok())
    }

    fn refuse(&self, why: Why, version: Option<u64>) {
        self.refused.add([&why], 1);
        let now = Instant::now();
        let mut said = lock(&self.said);
        if let Some(last) = said.get_mut(&why)
            && now.duration_since(last.at) < QUIET
        {
            last.left_out += 1;
            return;
        }
        let last = said.insert(
            why,
            Said {
                at: now,
                left_out: 0,
            },
        );
        drop(said);
        let left_out = last.map_or(0, |last| last.left_out);
        (self.notice)(Notice::Refused {
            why,
            version,
            left_out,
        });
    }
}

/// The file order of SCR-088, decision 7, and of SCR-004, part b, K5: `bytes` go into `folder` under `new_name`, which
/// then takes the place of `name`. A failure before the rename leaves the old file.
pub(crate) fn replace(
    folder: &Path,
    new_name: &str,
    name: &str,
    bytes: &[u8],
    host: &Host,
) -> io::Result<()> {
    let new = folder.join(new_name);
    // One that a crash left.
    match fs::remove_file(&new) {
        Err(error) if error.kind() != ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let renamed =
        write_new(&new, bytes, host).and_then(|()| (host.rename)(&new, &folder.join(name)));
    if renamed.is_err() {
        fs::remove_file(&new).ok();
        return renamed;
    }
    (host.sync)(&File::open(folder)?)
}

fn write_new(new: &Path, bytes: &[u8], host: &Host) -> io::Result<()> {
    // No `O_TRUNC`: the sandbox gives no right to it.
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(FILE_MODE)
        .open(new)?;
    (host.write)(&mut file, bytes)?;
    // By path, whatever the `umask` took away: the sandbox has no call for an open file.
    fs::set_permissions(new, Permissions::from_mode(FILE_MODE))?;
    (host.sync)(&file)
}

/// The worker: one Directory after the other, each in one blocking step. It ends only if a step panics.
pub async fn work(routes: Arc<Routes>, inbox: Arc<Inbox>) {
    loop {
        let new = inbox.next().await;
        let routes = Arc::clone(&routes);
        if spawn_blocking(move || routes.take(new)).await.is_err() {
            return;
        }
    }
}
