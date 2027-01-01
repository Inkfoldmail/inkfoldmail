//! The accounts' keys on the edge (card T15m; SCR-004, part b, K3 to K6 and K9): a `KeyBundle` that came over the link
//! waits in the one place of its pin, is checked under that pin, and becomes the account's one file, byte for byte.
//! Everything doubtful changes nothing and is told to the operator.
//!
//! The file is also the mark of the highest version, so a file that cannot be read or verified is **not** a missing one.
//! Not reviewed by a cryptographer. Test installs and disposable keys only.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, ErrorKind};
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use inkfold_config::Pin;
use inkfold_keybundle::{
    AikPublic, BUDGET, MOST_AHEAD, Pinned, Reader, Refusal, check, held_version,
};
use inkfold_obs::{Counter, MetricRefused, Registry, claim_carries_no_mail_data, metric};
use tokio::select;
use tokio::sync::Notify;
use tokio::task::spawn_blocking;
use tokio::time::{Instant, sleep_until};

use crate::routes::{Host, replace};

#[cfg(test)]
pub(crate) mod tests;

/// The one name under which a new file is written before it takes an account's name.
const NEW: &str = "new";
/// At most one line in this time for each pin and cause.
const QUIET: Duration = Duration::from_hours(1);
/// Between two looks at what every pin has.
const DAY: Duration = Duration::from_hours(24);
/// A bundle that expires within this time is told.
const WARN: Duration = Duration::from_hours(14 * 24);
/// Where the container has the account id and the version (SCR-049). **Hints:** no signature was checked yet.
const ACCOUNT_HINT: std::ops::Range<usize> = 36..52;
const VERSION_HINT: std::ops::Range<usize> = 60..68;

claim_carries_no_mail_data! {
    /// Why the operator should look, in the line and as the label of the counter.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    pub enum Cause {
        NoPin,
        NotSigned,
        Malformed,
        OverBudget,
        WrongAccount,
        WrongInstall,
        LowerVersion,
        Expired,
        TooFarAhead,
        OtherBytes,
        ClockUnreadable,
        Damaged,
        WriteFailed,
        ForeignName,
        Missing,
        HeldExpired,
        Expiring,
    }
}

impl From<Refusal> for Cause {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::NoPin => Self::NoPin,
            Refusal::NotSigned => Self::NotSigned,
            // `check` gets a bundle always, so `NoBundle` cannot come.
            Refusal::Malformed | Refusal::NoBundle => Self::Malformed,
            Refusal::OverBudget => Self::OverBudget,
            Refusal::WrongAccount => Self::WrongAccount,
            Refusal::WrongInstall => Self::WrongInstall,
            Refusal::LowerVersion => Self::LowerVersion,
            Refusal::Expired => Self::Expired,
        }
    }
}

/// One line. Never an account id, a key, a file's name or a bundle's version (INV-7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Notice {
    pub cause: Cause,
    /// The position in `[[pins]]`, from 0, if the cause has one.
    pub pin: Option<usize>,
    /// The `version` of the configuration, without which the position says nothing.
    pub config: u64,
}

/// For each pin the bundle that waits for the worker, and where the worker looks first.
struct Places {
    waiting: Vec<Option<Vec<u8>>>,
    turn: usize,
}

pub struct Keys {
    folder: PathBuf,
    pins: Vec<Pin>,
    install_id: [u8; 16],
    config: u64,
    host: Host,
    refused: Counter<1>,
    /// When the last line of each pin and cause went out. Nothing from the wire is a part of the key.
    said: Mutex<BTreeMap<(Option<usize>, Cause), Instant>>,
    notice: Box<dyn Fn(Notice) + Send + Sync>,
    places: Mutex<Places>,
    news: Notify,
}

/// Nothing panics while one of these is locked.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn version_hint(signed: &[u8]) -> Option<u64> {
    let bytes = signed.get(VERSION_HINT)?;
    bytes.try_into().ok().map(u64::from_be_bytes)
}

/// The name of an account's file: its id in 32 lower-case hex digits.
fn file_name(account: [u8; 16]) -> String {
    format!("{:032x}", u128::from_be_bytes(account))
}

fn is_account_name(name: &str) -> bool {
    name.len() == 32 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl Keys {
    /// `notice` must not block; any thread may call it.
    pub fn new(
        folder: PathBuf,
        pins: Vec<Pin>,
        install_id: [u8; 16],
        config: u64,
        host: Host,
        registry: &Registry,
        notice: impl Fn(Notice) + Send + Sync + 'static,
    ) -> Result<Self, MetricRefused> {
        let refused = registry.counter(metric!(
            "inkfoldmail_edge_keybundle_refused_total",
            "KeyBundles that were not stored, and what else the accounts' keys lack.",
            ["cause"]
        ))?;
        let places = Places {
            waiting: vec![None; pins.len()],
            turn: 0,
        };
        Ok(Self {
            folder,
            pins,
            install_id,
            config,
            host,
            refused,
            said: Mutex::default(),
            notice: Box::new(notice),
            places: Mutex::new(places),
            news: Notify::new(),
        })
    }

    /// Steps 1 to 3 of K4, for the link's task: it does not block, touches no file and checks no signature.
    pub fn put(&self, signed: &[u8]) {
        if signed.len() > BUDGET.bytes {
            return self.raise(Cause::OverBudget, None);
        }
        let Some(hint) = signed.get(ACCOUNT_HINT) else {
            return self.raise(Cause::Malformed, None);
        };
        let Some(at) = self.pins.iter().position(|pin| pin.account == hint) else {
            return self.raise(Cause::NoPin, None);
        };
        let Some(version) = version_hint(signed) else {
            return self.raise(Cause::Malformed, Some(at));
        };
        let dropped = {
            let mut places = lock(&self.places);
            let Some(place) = places.waiting.get_mut(at) else {
                return;
            };
            // The higher version keeps the place, whichever came first.
            let held = place
                .as_deref()
                .map(|held| (version_hint(held).cmp(&Some(version)), held == signed));
            match held {
                None => {
                    *place = Some(signed.to_vec());
                    None
                }
                Some((Ordering::Less, _)) => {
                    *place = Some(signed.to_vec());
                    Some(Cause::LowerVersion)
                }
                Some((Ordering::Greater, _)) => Some(Cause::LowerVersion),
                Some((Ordering::Equal, same)) => (!same).then_some(Cause::OtherBytes),
            }
        };
        self.news.notify_one();
        if let Some(cause) = dropped {
            self.raise(cause, Some(at));
        }
    }

    /// The next waiting one, the pins in turn. Dropping the wait loses nothing.
    async fn next(&self) -> (usize, Vec<u8>) {
        loop {
            let news = self.news.notified();
            if let Some(next) = self.waiting() {
                return next;
            }
            news.await;
        }
    }

    fn waiting(&self) -> Option<(usize, Vec<u8>)> {
        let mut places = lock(&self.places);
        let (turn, count) = (places.turn, places.waiting.len());
        for at in (turn..count).chain(0..turn.min(count)) {
            if let Some(signed) = places.waiting.get_mut(at).and_then(Option::take) {
                places.turn = at + 1;
                return Some((at, signed));
            }
        }
        None
    }

    /// Steps 4 to 8 of K4 for the pin at `at`. Blocks.
    pub fn take(&self, at: usize, new: &[u8]) {
        let Some(pin) = self.pins.get(at) else {
            return;
        };
        if let Err(cause) = self.judge(pin, new) {
            self.raise(cause, Some(at));
        }
    }

    fn pinned(&self, pin: &Pin, highest_version: Option<u64>) -> Pinned {
        Pinned {
            account: pin.account,
            install: self.install_id,
            aik: AikPublic(pin.aik),
            highest_version,
        }
    }

    fn judge(&self, pin: &Pin, new: &[u8]) -> Result<(), Cause> {
        let held = self.held(pin).map_err(|_| Cause::Damaged)?;
        let mut pinned = self.pinned(pin, None);
        if let Some(held) = &held {
            let version = held_version(&Reader, &pinned, held, &mut BUDGET.clone());
            pinned.highest_version = Some(version.map_err(|_| Cause::Damaged)?);
        }
        let now = (self.host.clock)().ok_or(Cause::ClockUnreadable)?;
        let mut budget = BUDGET;
        let valid = check(&Reader, Some(&pinned), Some(new), now, &mut budget)?;
        if valid.expires().saturating_sub(now) > MOST_AHEAD {
            return Err(Cause::TooFarAhead);
        }
        if Some(valid.version()) == pinned.highest_version {
            // The held one stays (K6).
            return if held.as_deref() == Some(new) {
                Ok(())
            } else {
                Err(Cause::OtherBytes)
            };
        }
        // The name is from the pin, never from the frame.
        replace(&self.folder, NEW, &file_name(pin.account), new, &self.host)
            .map_err(|_| Cause::WriteFailed)
    }

    /// The bytes of the account's file, or none if there is no file. **An error if something lies there that cannot be
    /// read.** At most one byte more than a bundle has is read, so that a longer file is refused and not cut.
    fn held(&self, pin: &Pin) -> io::Result<Option<Vec<u8>>> {
        let path = self.folder.join(file_name(pin.account));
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
        // `open` follows a link, so what is open is compared with what `lstat` saw: a link in its place is refused.
        if (opened.dev(), opened.ino()) != (found.dev(), found.ino()) {
            return Err(ErrorKind::InvalidInput.into());
        }
        let mut bytes = vec![0; BUDGET.bytes + 1];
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
        Ok(Some(bytes))
    }

    /// At the start, before the link is opened: `new` goes, and so does the file of every account that is not in the
    /// **whole** list of pins. Another name is left alone. A failure is told and ends nothing.
    pub fn sweep(&self) {
        match fs::remove_file(self.folder.join(NEW)) {
            Err(error) if error.kind() != ErrorKind::NotFound => {
                self.raise(Cause::WriteFailed, None);
            }
            _ => {}
        }
        let Ok(entries) = fs::read_dir(&self.folder) else {
            return self.raise(Cause::WriteFailed, None);
        };
        for entry in entries {
            let Ok(entry) = entry else {
                self.raise(Cause::WriteFailed, None);
                continue;
            };
            let name = entry.file_name();
            let Some(name) = name.to_str().filter(|name| is_account_name(name)) else {
                self.raise(Cause::ForeignName, None);
                continue;
            };
            let pinned = self.pins.iter().any(|pin| file_name(pin.account) == name);
            if !pinned && fs::remove_file(entry.path()).is_err() {
                self.raise(Cause::WriteFailed, None);
            }
        }
    }

    /// Tells each pin whose bundle is missing, damaged, expired or about to expire (K9). Blocks.
    pub fn look(&self) {
        let now = (self.host.clock)();
        if now.is_none() {
            self.raise(Cause::ClockUnreadable, None);
        }
        for (at, pin) in self.pins.iter().enumerate() {
            if let Some(cause) = self.lacks(pin, now) {
                self.raise(cause, Some(at));
            }
        }
    }

    fn lacks(&self, pin: &Pin, now: Option<Duration>) -> Option<Cause> {
        let held = match self.held(pin) {
            Ok(Some(held)) => held,
            Ok(None) => return Some(Cause::Missing),
            Err(_) => return Some(Cause::Damaged),
        };
        let pinned = self.pinned(pin, None);
        let mut budget = BUDGET;
        // Without a clock only the damage is told. Never zero in its place.
        let Some(now) = now else {
            let version = held_version(&Reader, &pinned, &held, &mut budget);
            return version.err().map(|_| Cause::Damaged);
        };
        match check(&Reader, Some(&pinned), Some(&held), now, &mut budget) {
            Ok(valid) => (valid.expires().saturating_sub(now) <= WARN).then_some(Cause::Expiring),
            Err(Refusal::Expired) => Some(Cause::HeldExpired),
            Err(_) => Some(Cause::Damaged),
        }
    }

    /// Counts it, and tells it if this pin and cause had no line for [`QUIET`].
    fn raise(&self, cause: Cause, pin: Option<usize>) {
        self.refused.add([&cause], 1);
        let now = Instant::now();
        let mut said = lock(&self.said);
        if said
            .get(&(pin, cause))
            .is_some_and(|last| now.duration_since(*last) < QUIET)
        {
            return;
        }
        said.insert((pin, cause), now);
        drop(said);
        (self.notice)(Notice {
            cause,
            pin,
            config: self.config,
        });
    }
}

/// The one worker: it looks at every pin at its start and once a day, and between two looks takes the waiting bundles,
/// one to its end before the next, each in a blocking step. So nothing else reads or writes an account's file meanwhile.
/// It ends only if a step panics.
pub async fn work(keys: Arc<Keys>) {
    loop {
        let shared = Arc::clone(&keys);
        if spawn_blocking(move || shared.look()).await.is_err() {
            return;
        }
        let next_look = Instant::now() + DAY;
        loop {
            let (at, new) = select! {
                // First the look, which a flood of bundles must not put off.
                biased;
                () = sleep_until(next_look) => break,
                waiting = keys.next() => waiting,
            };
            let shared = Arc::clone(&keys);
            if spawn_blocking(move || shared.take(at, &new)).await.is_err() {
                return;
            }
        }
    }
}
