//! An account's `KeyBundle` at the edge (SCR-004, part b, K3 to K7 and K9): read from the file that `edge-spool` wrote,
//! checked under the pin of the signed configuration, for each recipient. Every doubt is "no key", `451 4.7.0` (INV-6,
//! INV-16). Test installs and disposable test keys only.
//!
//! **What it does not catch** (K4): after its own restart no version is remembered, so an older bundle that the AIK did
//! sign is accepted until it expires. A forged or a foreign one never is.
//!
//! Not reviewed by a human cryptographer.

use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use inkfold_config::Pin;
use inkfold_keybundle::{
    AikPublic, BUDGET, Keys, MOST_AHEAD, Pinned, Reader, Refusal, ValidBundle, check,
};
use inkfold_obs::{Counter, Registry, claim_carries_no_mail_data, error, metric};
use inkfold_pgp::{Budget, Certificate};
use tokio::sync::oneshot;

use crate::ports::{Account, Recipient, Recipients};
use crate::routes::Folder;

#[cfg(test)]
pub mod tests;

/// What a certificate may cost to parse (T33c: `cert` is shorter than its container).
const CERTIFICATE: Budget = Budget {
    bytes: 16_384,
    packets: 256,
    depth: 1,
};
/// The checks that may wait for the thread. A starting value.
const WAITING: usize = 128;

claim_carries_no_mail_data! {
    /// Why there is no key. No data (INV-7). The first nine are the names of `Refusal`, which is foreign to this crate.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum NoKey {
        NoPin, NoBundle, NotSigned, Malformed, OverBudget, WrongAccount, WrongInstall, LowerVersion, Expired,
        Unreadable, NoClock, TooFarAhead, BadCertificate, QueueFull,
    }
}

impl From<Refusal> for NoKey {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::NoPin => Self::NoPin,
            Refusal::NoBundle => Self::NoBundle,
            Refusal::NotSigned => Self::NotSigned,
            Refusal::Malformed => Self::Malformed,
            Refusal::OverBudget => Self::OverBudget,
            Refusal::WrongAccount => Self::WrongAccount,
            Refusal::WrongInstall => Self::WrongInstall,
            Refusal::LowerVersion => Self::LowerVersion,
            Refusal::Expired => Self::Expired,
        }
    }
}

/// What this process remembers of one pin.
#[derive(Clone, Copy, Default)]
struct Memory {
    /// The highest version that has passed the check since the start.
    seen: Option<u64>,
    /// The cause that was last told, until a success.
    told: Option<NoKey>,
}

#[derive(Default)]
struct Memories {
    /// In the order of the pins.
    pins: Vec<Memory>,
    /// The pins change with a restart only, so this is told once.
    told_no_pin: bool,
}

/// The pins, the folder of the bundles and what was seen there.
pub struct KeyStore {
    folder: PathBuf,
    pins: Vec<Pin>,
    install_id: [u8; 16],
    config_version: u64,
    clock: Box<dyn Fn() -> SystemTime + Send + Sync>,
    refused: Counter<1>,
    /// Never held while a file is read.
    memories: Mutex<Memories>,
}

/// Why there is no [`KeyStore`].
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    Folder,
    Metric,
}

impl Refused {
    /// The line to end the program with.
    pub const fn line(self) -> &'static str {
        match self {
            Self::Folder => "the folder of the key bundles is not as it must be",
            Self::Metric => "a metric was refused",
        }
    }
}

impl KeyStore {
    /// Looks at the folder and repairs nothing (K5): a directory and no link, of `folder.owner` and `folder.group`,
    /// with mode 0710.
    ///
    /// # Errors
    /// Why the program must not start.
    pub fn open(
        folder: Folder<'_>,
        pins: &[Pin],
        install_id: [u8; 16],
        config_version: u64,
        clock: impl Fn() -> SystemTime + Send + Sync + 'static,
        registry: &Registry,
    ) -> Result<Self, Refused> {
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
        let refused = registry
            .counter(metric!(
                "inkfoldmail_edge_no_key_total",
                "Times a pin began to refuse for want of a key, or the key check queue was full.",
                ["cause"]
            ))
            .map_err(|_| Refused::Metric)?;
        let memories = Memories {
            pins: vec![Memory::default(); pins.len()],
            told_no_pin: false,
        };
        Ok(Self {
            folder: path,
            pins: pins.to_vec(),
            install_id,
            config_version,
            clock: Box::new(clock),
            refused,
            memories: Mutex::new(memories),
        })
    }

    /// Runs `with` on the account's bundle if it is valid now. Blocks.
    ///
    /// # Errors
    /// Why there is no key. It is told once for each pin and cause (K9).
    pub fn with_valid<T>(
        &self,
        account: &[u8; 16],
        with: impl FnOnce(&ValidBundle<Keys<'_>>) -> T,
    ) -> Result<T, NoKey> {
        let pin = self.pins.iter().position(|pin| pin.account == *account);
        let mut bytes = Vec::new();
        let valid = pin
            .ok_or(NoKey::NoPin)
            .and_then(|pin| self.valid(pin, &mut bytes));
        self.tell(pin, valid.as_ref().err().copied());
        valid.map(|bundle| with(&bundle))
    }

    fn valid<'a>(&self, at: usize, bytes: &'a mut Vec<u8>) -> Result<ValidBundle<Keys<'a>>, NoKey> {
        let pin = self.pins.get(at).ok_or(NoKey::NoPin)?;
        *bytes = read_file(&self.folder.join(file_name(&pin.account)))?;
        if bytes.len() > BUDGET.bytes {
            return Err(NoKey::OverBudget);
        }
        let now = (self.clock)()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| NoKey::NoClock)?;
        let pinned = Pinned {
            account: pin.account,
            install: self.install_id,
            aik: AikPublic(pin.aik),
            highest_version: self.lock().pins.get(at).and_then(|memory| memory.seen),
        };
        let signed = Some(bytes.as_slice());
        let bundle = check(&Reader, Some(&pinned), signed, now, &mut BUDGET.clone())?;
        // Raised at once, so that a bundle that fails below still counts (K4: "seen").
        self.raise(at, bundle.version());
        if bundle.expires().saturating_sub(now) > MOST_AHEAD {
            return Err(NoKey::TooFarAhead);
        }
        let certificate = Certificate::from_bytes(bundle.keys().cert, &mut CERTIFICATE.clone());
        if !certificate.is_ok_and(|certificate| certificate.can_be_sealed_to()) {
            return Err(NoKey::BadCertificate);
        }
        Ok(bundle)
    }

    /// Two checks at once can only raise the number.
    fn raise(&self, at: usize, version: u64) {
        if let Some(memory) = self.lock().pins.get_mut(at) {
            memory.seen = memory.seen.max(Some(version));
        }
    }

    /// The alert at the edge (K9): a line and a count when a pin begins to refuse for a cause. A success clears it.
    fn tell(&self, pin: Option<usize>, cause: Option<NoKey>) {
        let news = {
            let mut memories = self.lock();
            match pin.and_then(|pin| memories.pins.get_mut(pin)) {
                Some(memory) => std::mem::replace(&mut memory.told, cause) != cause,
                None => !std::mem::replace(&mut memories.told_no_pin, true),
            }
        };
        let Some(cause) = cause.filter(|_| news) else {
            return;
        };
        self.refused.add([&cause], 1);
        let config_version = self.config_version;
        match pin {
            Some(pin) => error!(
                "no key for a recipient",
                cause = cause,
                pin = pin,
                config_version = config_version
            ),
            None => error!(
                "no key for a recipient",
                cause = cause,
                config_version = config_version
            ),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Memories> {
        self.memories.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The name comes from the pin, never from the wire (K3): 32 lower-case hex digits.
fn file_name(account: &[u8; 16]) -> String {
    format!("{:032x}", u128::from_be_bytes(*account))
}

/// At most one byte more than a bundle may have. A link, a folder and a pipe are never opened.
fn read_file(path: &Path) -> Result<Vec<u8>, NoKey> {
    let named = fs::symlink_metadata(path).map_err(|error| match error.kind() {
        ErrorKind::NotFound => NoKey::NoBundle,
        _ => NoKey::Unreadable,
    })?;
    if !named.is_file() {
        return Err(NoKey::Unreadable);
    }
    let file = File::open(path).map_err(|_| NoKey::Unreadable)?;
    let opened = file.metadata().map_err(|_| NoKey::Unreadable)?;
    if (opened.dev(), opened.ino()) != (named.dev(), named.ino()) {
        return Err(NoKey::Unreadable);
    }
    let mut bytes = Vec::new();
    file.take(BUDGET.bytes as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| NoKey::Unreadable)?;
    Ok(bytes)
}

/// The lookup of the Directory with the keys behind it: an account without a valid key is `Recipient::NoKey`.
/// **A session gets this and never the lookup alone,** or no key is looked at before the end of the message.
///
/// One thread of its own reads and checks, so that nothing blocks the runtime. The session gives up after its
/// deadline on a lookup, which is "no key".
#[derive(Clone)]
pub struct Keyed<R> {
    lookup: R,
    asks: SyncSender<([u8; 16], oneshot::Sender<bool>)>,
    store: Arc<KeyStore>,
}

impl<R: Recipients> Keyed<R> {
    /// Starts the thread inside the sandbox. The receiver closes when that thread ends.
    ///
    /// # Errors
    /// The line to end with.
    pub fn new(
        lookup: R,
        store: Arc<KeyStore>,
    ) -> Result<(Self, oneshot::Receiver<()>), &'static str> {
        let (asks, waiting) = sync_channel::<([u8; 16], oneshot::Sender<bool>)>(WAITING);
        let (alive, ended) = oneshot::channel::<()>();
        let worker_store = Arc::clone(&store);
        let checks = move || {
            let _alive = alive;
            for (account, answer) in waiting {
                // Nobody waits for one that its session has given up.
                if !answer.is_closed() {
                    answer
                        .send(worker_store.with_valid(&account, |_| ()).is_ok())
                        .ok();
                }
            }
        };
        // Not `spawn_blocking`: it panics when there is no thread.
        thread::Builder::new()
            .spawn(checks)
            .map_err(|_| "no thread to check the key bundles")?;
        Ok((
            Self {
                lookup,
                asks,
                store,
            },
            ended,
        ))
    }
}

impl<R: Recipients> Recipients for Keyed<R> {
    async fn look_up(&mut self, path: &[u8]) -> Recipient {
        let found = self.lookup.look_up(path).await;
        let Recipient::Accepted(Account(account)) = found else {
            return found;
        };
        let (answer, valid) = oneshot::channel();
        match self.asks.try_send((account, answer)) {
            Ok(()) if valid.await == Ok(true) => found,
            Err(TrySendError::Full(_)) => {
                self.store.refused.add([&NoKey::QueueFull], 1);
                Recipient::NoKey
            }
            _ => Recipient::NoKey,
        }
    }

    /// Bare `<Postmaster>` is accepted whatever its key (SCR-029, rule 11). The check before sealing covers it.
    async fn postmaster(&mut self) -> Option<Account> {
        self.lookup.postmaster().await
    }
}
