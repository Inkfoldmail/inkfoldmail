//! The Directory of this edge: the file that `edge-spool` writes, read here every 10 seconds, and the lookup of a
//! recipient in it (SCR-088, decisions 2, 4, 5, 7 and 8; SCR-118). Test installs only.
//!
//! Not reviewed by a human cryptographer.

use std::fs::{self, File};
use std::future::Future;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{TrySendError, sync_channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use inkfold_obs::error;
use inkfold_signed::directory::{self, Answer, Current, Decision, Directory, Refusal};
use inkfold_smtp_codec::{Budget, COMMAND_LINE, MailboxError, mailbox};
use zeroize::Zeroizing;

use crate::ports::{Account, Recipient, Recipients};

#[cfg(test)]
pub mod tests;

/// The name of the file in the folder.
const FILE: &str = "directory";
/// How often the file is looked at (SCR-088, decision 7).
const LOOK_EVERY: Duration = Duration::from_secs(10);
/// The fixed refusal when the directory worker cannot start.
pub const WATCH_REFUSED: &str = "no thread to watch the directory, not listening";

/// Where the file lies, and who has to own it.
#[derive(Clone, Copy)]
pub struct Folder<'a> {
    pub path: &'a Path,
    pub owner: u32,
    pub group: u32,
}

/// `edge-keyd/src/serve.rs` passes its clock the same way. A time before 1970 is "the clock cannot be read".
pub type Clock = fn() -> SystemTime;

inkfold_obs::claim_carries_no_mail_data! {
    /// Why the file was not taken. No data (INV-7). `directory::Refusal` is foreign to this crate and not `LogSafe`,
    /// so its eleven names are here.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Refused {
        Folder, File, Unreadable, Clock,
        OverBudget, WrongLabel, TooShort, NotSigned, Malformed, OtherInstall,
        FromTheFuture, Older, Conflict, Expired, TooFarAhead,
    }
}

impl From<Refusal> for Refused {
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

/// The Directory in use, and what is needed to look at the file again.
pub struct Routes {
    folder: PathBuf,
    owner: u32,
    group: u32,
    directory_key: [u8; 32],
    install_id: [u8; 16],
    /// `edge.postmaster`, in its two halves.
    postmaster: Option<(Vec<u8>, Vec<u8>)>,
    clock: Clock,
    /// Held only to clone or to replace the `Arc`.
    current: Mutex<Arc<Current>>,
    /// The last refusal that was told. A look holds it for its whole run, so two looks never overlap.
    told: Mutex<Option<Refused>>,
}

/// Why a load failed, and the version of the file if it was read.
type Failed = (Refused, Option<u64>);

impl Routes {
    /// Reads and checks once, on the calling thread. `Err` means that there is no Directory to start with (B3.2).
    ///
    /// # Errors
    /// Why the file was not taken.
    pub fn open(
        folder: Folder<'_>,
        directory_key: [u8; 32],
        install_id: [u8; 16],
        postmaster: &str,
        clock: Clock,
    ) -> Result<Self, Refused> {
        let mut room = [0; COMMAND_LINE];
        let halves = mailbox(
            postmaster.as_bytes(),
            &mut room,
            &mut Budget::new(COMMAND_LINE),
        );
        let halves = halves
            .ok()
            .map(|found| (found.local.to_vec(), found.domain.to_vec()));
        let folder_path = folder.path.to_path_buf();
        let first = load(&folder, &directory_key, &install_id, clock, None);
        let current = match first.map_err(|(refused, _)| refused)? {
            Decision::Take(current) => current,
            // Cannot happen: with none at hand there is nothing to be the same as.
            Decision::Same => return Err(Refused::Conflict),
        };
        Ok(Self {
            folder: folder_path,
            owner: folder.owner,
            group: folder.group,
            directory_key,
            install_id,
            postmaster: halves,
            clock,
            current: Mutex::new(Arc::new(current)),
            told: Mutex::default(),
        })
    }

    /// One look at the file. A refusal keeps the one in use, and is logged when it is not the one of the last look.
    /// Blocks.
    ///
    /// # Errors
    /// Why the file was not taken.
    pub fn look(&self) -> Result<(), Refused> {
        let mut told = lock(&self.told);
        let at_hand = self.current();
        let folder = Folder {
            path: &self.folder,
            owner: self.owner,
            group: self.group,
        };
        let loaded = load(
            &folder,
            &self.directory_key,
            &self.install_id,
            self.clock,
            Some(at_hand.directory()),
        );
        match loaded {
            Ok(decision) => {
                if let Decision::Take(current) = decision {
                    *lock(&self.current) = Arc::new(current);
                }
                *told = None;
                Ok(())
            }
            Err((refused, version)) => {
                if *told != Some(refused) {
                    match version {
                        Some(version) => {
                            error!("directory refused", cause = refused, version = version);
                        }
                        None => error!("directory refused", cause = refused),
                    }
                    *told = Some(refused);
                }
                Err(refused)
            }
        }
    }

    /// Starts the worker and gives back the task that schedules its looks. That task gives the fixed line when the
    /// worker has stopped.
    ///
    /// # Errors
    /// The fixed line if the worker could not start.
    pub fn watch(self: Arc<Self>) -> Result<impl Future<Output = &'static str>, &'static str> {
        // One tick waits at most, so a disk that hangs queues no looks.
        let (ticks, waiting) = sync_channel::<()>(1);
        // Not `spawn_blocking`: it panics when there is no thread.
        let looks = move || {
            for () in waiting {
                // `look` has logged it.
                self.look().ok();
            }
        };
        thread::Builder::new()
            .spawn(looks)
            .map_err(|_| WATCH_REFUSED)?;
        Ok(async move {
            loop {
                tokio::time::sleep(LOOK_EVERY).await;
                if let Err(TrySendError::Disconnected(())) = ticks.try_send(()) {
                    return "the watcher of the directory has ended";
                }
            }
        })
    }

    fn current(&self) -> Arc<Current> {
        Arc::clone(&lock(&self.current))
    }

    fn look_up_now(&self, path: &[u8]) -> Recipient {
        let Some(now) = since_1970(self.clock) else {
            return Recipient::Expired;
        };
        let current = self.current();
        // `find` looks at the time first, so this asks only whether it has expired: before the address is parsed.
        if current.find(b"", b"", now) == Answer::Expired {
            return Recipient::Expired;
        }
        let mut room = [0; COMMAND_LINE];
        let parsed = mailbox(path, &mut room, &mut Budget::new(COMMAND_LINE));
        let address = match parsed {
            Ok(address) => address,
            Err(MailboxError::NotAscii) => return Recipient::Unknown,
            Err(MailboxError::Syntax | MailboxError::OverBudget) => return Recipient::Syntax,
        };
        match current.find(address.local, address.domain, now) {
            Answer::Account(account) => Recipient::Accepted(Account(account)),
            Answer::Expired => Recipient::Expired,
            Answer::Unknown
                if is_postmaster(address.local) && current.has_domain(address.domain) =>
            {
                let account = self.postmaster_in(&current, now);
                account.map_or(Recipient::NoKey, Recipient::Accepted)
            }
            Answer::Unknown => Recipient::Unknown,
        }
    }

    fn postmaster_in(&self, current: &Current, now: Duration) -> Option<Account> {
        let (local, domain) = self.postmaster.as_ref()?;
        match current.find(local, domain, now) {
            Answer::Account(account) => Some(Account(account)),
            Answer::Unknown | Answer::Expired => None,
        }
    }
}

impl Recipients for Arc<Routes> {
    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the lookup is in memory; `keys::Keyed` waits for the KeyBundle"
    )]
    async fn look_up(&mut self, path: &[u8]) -> Recipient {
        self.look_up_now(path)
    }

    #[expect(clippy::unused_async_trait_impl, reason = "as `look_up`")]
    async fn postmaster(&mut self) -> Option<Account> {
        let now = since_1970(self.clock)?;
        self.postmaster_in(&self.current(), now)
    }
}

/// The local part of an address of postmaster: `postmaster` in any case of letters, alone or before a `+`, and only
/// with characters that an unquoted local part takes, which are those of the normal form.
fn is_postmaster(local: &[u8]) -> bool {
    let Some((name, tag)) = local.split_at_checked(b"postmaster".len()) else {
        return false;
    };
    if !name.eq_ignore_ascii_case(b"postmaster") || !matches!(tag.first(), None | Some(b'+')) {
        return false;
    }
    let address = [local, b"@a"].concat();
    let mut room = [0; COMMAND_LINE];
    mailbox(&address, &mut room, &mut Budget::new(COMMAND_LINE)).is_ok()
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn since_1970(clock: Clock) -> Option<Duration> {
    clock().duration_since(UNIX_EPOCH).ok()
}

/// One load: the folder, the file, its signature, the clock, and whether the edge takes it.
fn load(
    folder: &Folder<'_>,
    directory_key: &[u8; 32],
    install_id: &[u8; 16],
    clock: Clock,
    at_hand: Option<&Directory>,
) -> Result<Decision, Failed> {
    let container = read_file(folder).map_err(|refused| (refused, None))?;
    let new = directory::read(directory_key, container, &mut directory::BUDGET.clone())
        .map_err(|refusal| (refusal.into(), None))?;
    let version = Some(new.version());
    let now = since_1970(clock).ok_or((Refused::Clock, version))?;
    directory::decide(new, at_hand, install_id, now).map_err(|refusal| (refusal.into(), version))
}

/// The bytes of the file, if folder and file are as they must be. At most one byte more than a Directory has, which
/// [`directory::read`] refuses.
fn read_file(folder: &Folder<'_>) -> Result<Zeroizing<Vec<u8>>, Refused> {
    // Without a slash at the end, because `lstat` follows a link that has one.
    let path: PathBuf = folder.path.components().collect();
    let found = fs::symlink_metadata(&path).map_err(|_| Refused::Folder)?;
    if !found.is_dir()
        || found.uid() != folder.owner
        || found.gid() != folder.group
        || found.mode() & 0o7777 != 0o710
    {
        return Err(Refused::Folder);
    }
    let file = open_file(&path.join(FILE), folder.owner)?;
    let most = directory::BUDGET.bytes + 1;
    // All the room at once: a buffer that grows leaves `dir_key` in the old memory.
    let mut bytes = Zeroizing::new(Vec::with_capacity(most));
    file.take(most as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| Refused::Unreadable)?;
    Ok(bytes)
}

/// The file, opened, if it is a plain file of `owner` with mode 0644.
fn open_file(path: &Path, owner: u32) -> Result<File, Refused> {
    let named = fs::symlink_metadata(path).map_err(|_| Refused::Unreadable)?;
    // A link and a pipe are never opened.
    if !named.is_file() || named.uid() != owner || named.mode() & 0o7777 != 0o644 {
        return Err(Refused::File);
    }
    let file = File::open(path).map_err(|_| Refused::Unreadable)?;
    let opened = file.metadata().map_err(|_| Refused::Unreadable)?;
    if (opened.dev(), opened.ino()) != (named.dev(), named.ino()) {
        return Err(Refused::File);
    }
    Ok(file)
}
