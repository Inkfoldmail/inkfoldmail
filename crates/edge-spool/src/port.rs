//! The link's port over the real spool (card T15d2, second half; SCR-042, SCR-043, SCR-054): it lists the stored records,
//! reads and writes them, and deletes a file after [`Port::delivered`] and for no other reason. Every other end of a
//! record leaves its file where it is.
//!
//! Every call of the spool blocks, so each runs in a blocking step ([`SpoolPort::step`]) that goes on to its end also if
//! nobody waits for it any more.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::convert::Infallible;
use std::future::pending;
use std::mem;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use inkfold_evp::{
    Backoff, Deliver, DeliverPiece, EdgeToVault, FrameError, Key, LARGEST_PIECE, Uuid, VaultToEdge,
};
use inkfold_spool::{Budget, Error, Name, Parts, Spool, Taken};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::select;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio::task::spawn_blocking;
use tokio::time::{Instant, sleep_until};

use crate::keys::Keys;
use crate::link::{NotRead, NotWhole, Port, SpoolStopped, unless_stopped};
use crate::out::{OutFrame, Pipe};
use crate::routes::Inbox;
use crate::service::Calls;
use crate::stop::Stop;

/// The most records that are offered to the link and have no `Ack`. Also the capacity for its [`crate::link::Link`].
pub const OFFERED: usize = 256;

/// The most of them for one account, so that one full mailbox does not stop the others.
const OF_ONE_ACCOUNT: usize = 32;

/// When so many deletions are owed, the disk is broken as a whole and nothing new is offered.
const OWED: usize = 4096;

/// Enough for every record that the spool's writer accepts (SCR-056, decision 6).
const FIRST_READ: usize = 75_563_007;

/// A pass can miss a name, so there is one now and then although nothing happened.
const PASS_AGAIN: Duration = Duration::from_secs(60);
const BETWEEN_PASSES: Duration = Duration::from_secs(1);

/// What the operator should hear. No id, no file name and no text of an error (INV-7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Notice {
    /// A stored record is damaged or of an unknown version. Its file is kept. Once for each record.
    Damaged,
    /// Somebody took the file of a record away. Once for each record.
    Missing,
    /// This program cannot send a record that its own spool accepted. Its file is kept. Once for each record.
    Unsendable,
    /// The disk failed at the read of a record. Once until a first read succeeds.
    NotRead,
    /// The directory cannot be listed. Once until a pass succeeds.
    NotListed,
    /// The vault has a record, and its file cannot be deleted. Once for each record until its file is gone.
    NotDeleted,
}

/// The process has one, with one [`crate::link::Link`], for as long as it runs: a record that was given to the link is
/// not given again.
pub struct SpoolPort {
    shared: Arc<Shared>,
    /// For the first read of a record until its body is over, also across connections.
    one_reading: Arc<Semaphore>,
    /// The Directory that waits to be checked and stored.
    directories: Arc<Inbox>,
    pipe: Pipe,
    /// Where a `KeyBundle` waits to be checked and stored. Without it one is dropped.
    keys: Option<Arc<Keys>>,
}

struct Shared {
    spool: &'static Spool,
    stop: Stop,
    calls: Arc<Calls>,
    notice: Box<dyn Fn(Notice) + Send + Sync>,
    book: Mutex<Book>,
    /// The operator has heard that the disk does not read.
    told_of_disk: AtomicBool,
    /// What the link has dropped. Its mark ends in the next first read: that waits for the lock which a commit holds
    /// while it syncs, and the drop may be on the one thread of the runtime.
    returned: Mutex<Vec<Taken<'static>>>,
    /// Something is in `fresh` or `again`.
    to_link: Notify,
    to_work: Notify,
}

/// What the port knows of the records. Never locked during a call of the spool.
#[derive(Default)]
struct Book {
    /// From the pass that found them until their `Ack`.
    offered: BTreeSet<Key>,
    /// Those that [`Port::next`] has not given yet.
    fresh: VecDeque<Key>,
    /// From the `Ack` until the file is gone.
    owed: BTreeMap<Key, Owed>,
    deletions: VecDeque<(Key, Taken<'static>)>,
    /// Those of `owed` that go to the vault once more, for a new `Ack`.
    again: VecDeque<Key>,
    /// Since the last pass began: a store has ended; a place has become free.
    stored: bool,
    freed: bool,
    /// The last pass left records for which there was no place.
    left: bool,
    /// The operator has heard that these cannot be sent.
    told: BTreeSet<Key>,
}

#[derive(Default)]
struct Owed {
    /// One step for each deletion that failed.
    backoff: Backoff,
    /// When the record goes to the vault once more. None while it does, or while its deletion waits.
    due: Option<Instant>,
}

/// What became of a name that a pass found.
#[derive(PartialEq, Eq)]
enum Place {
    Known,
    New,
    /// Its account has no place left.
    None,
    /// Nobody has.
    Full,
}

impl Book {
    fn place(&mut self, key: Key) -> Place {
        if self.offered.contains(&key) || self.owed.contains_key(&key) {
            return Place::Known;
        }
        if self.offered.len() >= OFFERED || self.owed.len() >= OWED {
            return Place::Full;
        }
        let of_account = self.offered.iter().filter(|at| at.account == key.account);
        if of_account.count() >= OF_ONE_ACCOUNT {
            return Place::None;
        }
        self.offered.insert(key);
        self.fresh.push_back(key);
        Place::New
    }

    /// New mail first: a record that goes again waits only for its deletion.
    fn next(&mut self) -> Option<Key> {
        let fresh = self.fresh.pop_front();
        fresh.or_else(|| self.again.pop_front())
    }

    fn wants_a_pass(&self) -> bool {
        self.stored || (self.freed && self.left)
    }

    /// The file is gone.
    fn forget(&mut self, key: Key) {
        self.freed |= self.owed.len() >= OWED;
        self.owed.remove(&key);
        self.told.remove(&key);
    }

    /// The deletion failed and the file is still there (SCR-042, open point 1). Whether it is the first time.
    fn owe(&mut self, key: Key, now: Instant) -> bool {
        let owed = self.owed.entry(key).or_default();
        let first = owed.backoff.wait().is_zero();
        owed.backoff.failed();
        owed.due = Some(now + owed.backoff.wait());
        first
    }

    /// Offers once more what is due. Whether anything was, and when the next one is.
    fn offer_again(&mut self, now: Instant) -> (bool, Option<Instant>) {
        let had = self.again.len();
        for (key, owed) in &mut self.owed {
            if owed.due.is_some_and(|due| due <= now) {
                owed.due = None;
                self.again.push_back(*key);
            }
        }
        let next = self.owed.values().filter_map(|owed| owed.due).min();
        (self.again.len() > had, next)
    }
}

/// What an error of the spool means for the record, or for the pass, that met it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Meaning {
    Stopped,
    Damaged,
    Missing,
    /// It says nothing about the file.
    Disk,
    /// A fault of this program.
    Fault,
}

/// `stopped` is what the spool says after the error: a stopped spool can answer with another kind.
fn meaning(error: &Error, stopped: bool) -> Meaning {
    match error {
        _ if stopped => Meaning::Stopped,
        Error::Stopped => Meaning::Stopped,
        Error::Damaged | Error::UnknownVersion => Meaning::Damaged,
        Error::NotFound => Meaning::Missing,
        Error::Io(_) | Error::NoRoom => Meaning::Disk,
        _ => Meaning::Fault,
    }
}

impl Shared {
    /// Nothing panics while it is locked.
    fn book(&self) -> MutexGuard<'_, Book> {
        self.book.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn returned(&self) -> MutexGuard<'_, Vec<Taken<'static>>> {
        self.returned.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Tells once that a record cannot be sent.
    fn tell(&self, key: Key, meaning: Meaning) {
        let (notice, news) = match meaning {
            Meaning::Stopped => return,
            Meaning::Disk => {
                let told = self.told_of_disk.swap(true, Ordering::Relaxed);
                (Notice::NotRead, !told)
            }
            Meaning::Damaged => (Notice::Damaged, self.book().told.insert(key)),
            Meaning::Missing => (Notice::Missing, self.book().told.insert(key)),
            Meaning::Fault => (Notice::Unsendable, self.book().told.insert(key)),
        };
        if news {
            (self.notice)(notice);
        }
    }

    /// Offers what is stored and not known yet, as far as there are places.
    fn pass(&self) -> Result<(), Error> {
        let mut book = self.book();
        // Before the listing, so that a record that it misses calls for another pass.
        book.stored = false;
        book.freed = false;
        drop(book);
        let mut left = false;
        for name in self.spool.ready()? {
            let place = self.book().place(key_of(&name?));
            left |= matches!(place, Place::None | Place::Full);
            match place {
                Place::New => self.to_link.notify_one(),
                Place::Full => break,
                Place::Known | Place::None => {}
            }
        }
        self.book().left = left;
        Ok(())
    }

    /// The first whole read, and everything else that can fail before the first byte goes out.
    fn first_read(
        self: &Arc<Self>,
        key: Key,
        permit: OwnedSemaphorePermit,
    ) -> Result<ToSend, Error> {
        let returned = mem::take(&mut *self.returned());
        drop(returned);
        let taken = self.spool.take(&Name::of(key.delivery_id, key.account))?;
        let sent = Sent {
            key,
            taken: Some(taken),
            shared: Arc::clone(self),
        };
        let taken = sent.taken.as_ref().ok_or(Error::NotFound)?;
        let record = taken.check(&mut Budget::new(FIRST_READ))?;
        let header = record.header();
        let mut edge_sig = [[0; 32]; 2];
        edge_sig
            .as_flattened_mut()
            .copy_from_slice(record.edge_sig());
        let mut deliver = Vec::new();
        EdgeToVault::Deliver(Deliver {
            delivery_id: header.delivery_id,
            account: Uuid(header.account),
            routing: &header.routing,
            seal_epoch: header.seal_epoch,
            lens: header.lens,
            edge_sig,
        })
        .write(&mut deliver)
        // The spool reads a longer `routing` than the link takes.
        .map_err(|_| Error::BadRecord)?;
        let to_send = ToSend {
            deliver,
            parts: record.parts()?,
            left: header.lens.into_iter().map(u64::from).sum(),
            sent,
            _permit: permit,
        };
        self.told_of_disk.store(false, Ordering::Relaxed);
        Ok(to_send)
    }
}

fn key_of(name: &Name) -> Key {
    let ids = name.ids();
    let half = |from: usize| std::array::from_fn(|at| ids[from + at]);
    Key {
        delivery_id: half(0),
        account: half(16),
    }
}

/// The right to delete the file of one record. Dropping it gives the record back.
pub struct Sent {
    key: Key,
    /// None only after [`Port::delivered`].
    taken: Option<Taken<'static>>,
    shared: Arc<Shared>,
}

impl Drop for Sent {
    fn drop(&mut self) {
        if let Some(taken) = self.taken.take() {
            self.shared.returned().push(taken);
        }
    }
}

/// A record that was read whole and checked.
pub struct ToSend {
    /// The whole frame.
    deliver: Vec<u8>,
    parts: Parts<'static>,
    /// The bytes of the parts that were not read for sending yet.
    left: u64,
    // Declared before the permit: the record is back before the next read begins.
    sent: Sent,
    _permit: OwnedSemaphorePermit,
}

impl ToSend {
    /// The next piece, in its frame. It moves through the blocking step, so that the permit stays with the read.
    fn piece(mut self) -> Result<(Self, Vec<u8>), Error> {
        let len = usize::try_from(self.left).map_or(LARGEST_PIECE, |left| left.min(LARGEST_PIECE));
        let mut bytes = vec![0; len];
        let mut filled = 0;
        while filled < len {
            match self.parts.read(&mut bytes[filled..])? {
                0 => return Err(Error::Damaged),
                read => filled += read,
            }
        }
        self.left -= len as u64;
        let mut frame = Vec::new();
        EdgeToVault::DeliverPiece(DeliverPiece { bytes: &bytes })
            .write(&mut frame)
            .map_err(|_| Error::BadRecord)?;
        Ok((self, frame))
    }
}

impl SpoolPort {
    /// `stop` is the one of the process, and `calls` what [`crate::service::run`] watches: a call that hangs, a first
    /// read above all, stops the mail in silence, and only that line tells of it. `notice` must not block; any thread
    /// may call it.
    pub fn new(
        spool: &'static Spool,
        stop: Stop,
        calls: Arc<Calls>,
        notice: impl Fn(Notice) + Send + Sync + 'static,
    ) -> Self {
        Self {
            shared: Arc::new(Shared {
                spool,
                stop,
                calls,
                notice: Box::new(notice),
                book: Mutex::default(),
                told_of_disk: AtomicBool::new(false),
                returned: Mutex::default(),
                to_link: Notify::new(),
                to_work: Notify::new(),
            }),
            one_reading: Arc::new(Semaphore::new(1)),
            keys: None,
            directories: Arc::default(),
            pipe: Pipe::default(),
        }
    }

    /// Gives each `KeyBundle` of the link to `keys`.
    pub fn with_keys(mut self, keys: Arc<Keys>) -> Self {
        self.keys = Some(keys);
        self
    }

    /// The pipe of outgoing mail, for [`crate::out::serve`].
    pub fn pipe(&self) -> Pipe {
        self.pipe.clone()
    }

    /// Where [`Port::directory`] puts what [`crate::routes::work`] takes.
    pub fn directories(&self) -> Arc<Inbox> {
        Arc::clone(&self.directories)
    }

    /// A commit has ended, also one that failed. Any thread may call this.
    pub fn stored(&self) {
        self.shared.book().stored = true;
        self.shared.to_work.notify_one();
    }

    /// Lists the stored records and deletes the delivered ones, until the spool stops. Run it once, beside
    /// [`crate::attempts::keep_up`]. A step that hangs on the disk outlives it, so nobody waits for that.
    pub async fn work(&self) -> SpoolStopped {
        match unless_stopped(self, self.list_and_delete()).await {
            Ok(never) => match never {},
            Err(stopped) => stopped,
        }
    }

    async fn list_and_delete(&self) -> Infallible {
        let shared = &self.shared;
        // When the last pass ended, and the wait after one that failed.
        let mut passed: Option<Instant> = None;
        let mut failed = Backoff::default();
        loop {
            let news = shared.to_work.notified();
            let now = Instant::now();
            let ((offered, due), wants_a_pass) = {
                let mut book = shared.book();
                (book.offer_again(now), book.wants_a_pass())
            };
            if offered {
                shared.to_link.notify_one();
            }
            let pass_at = passed.map_or(now, |passed| {
                passed
                    + if !failed.wait().is_zero() {
                        failed.wait()
                    } else if wants_a_pass {
                        BETWEEN_PASSES
                    } else {
                        PASS_AGAIN
                    }
            });
            if pass_at <= now {
                match self.step(None, |shared| shared.pass()).await {
                    Ok(()) => failed.succeeded(),
                    Err(Meaning::Stopped) => pending().await,
                    Err(_) => {
                        if failed.wait().is_zero() {
                            (shared.notice)(Notice::NotListed);
                        }
                        failed.failed();
                    }
                }
                passed = Some(Instant::now());
                continue;
            }
            let deletion = shared.book().deletions.pop_front();
            if let Some((key, taken)) = deletion {
                match self.step(None, move |_| taken.remove()).await {
                    Ok(()) => shared.book().forget(key),
                    Err(Meaning::Stopped) => pending().await,
                    Err(_) => {
                        let first = shared.book().owe(key, Instant::now());
                        if first {
                            (shared.notice)(Notice::NotDeleted);
                        }
                    }
                }
                continue;
            }
            select! {
                () = news => {}
                () = sleep_until(due.map_or(pass_at, |due| due.min(pass_at))) => {}
            }
        }
    }

    /// One call of the spool, on a thread where it may block. The error is judged there, so that a stop is raised also
    /// if nobody waits any more. `about` is the record that it reads for sending.
    async fn step<T: Send + 'static>(
        &self,
        about: Option<Key>,
        call: impl FnOnce(&Arc<Shared>) -> Result<T, Error> + Send + 'static,
    ) -> Result<T, Meaning> {
        let shared = Arc::clone(&self.shared);
        let step = spawn_blocking(move || {
            let judged = AssertUnwindSafe(|| {
                let ended = shared.calls.time(|| call(&shared));
                ended.map_err(|error| {
                    let meaning = meaning(&error, shared.spool.used_bytes().is_err());
                    if let Some(key) = about {
                        shared.tell(key, meaning);
                    }
                    meaning
                })
            });
            // After a panic, also one of `notice`, nobody knows the state of the spool, so that is a stop.
            let ended = catch_unwind(judged).unwrap_or(Err(Meaning::Stopped));
            if matches!(ended, Err(Meaning::Stopped)) {
                shared.stop.raise();
            }
            ended
        });
        // It is cancelled only when the runtime ends.
        step.await.unwrap_or(Err(Meaning::Stopped))
    }
}

impl Port for SpoolPort {
    type Record = ToSend;
    type Sent = Sent;

    async fn next(&self) -> Key {
        loop {
            let news = self.shared.to_link.notified();
            let key = self.shared.book().next();
            if let Some(key) = key {
                return key;
            }
            news.await;
        }
    }

    async fn read(&self, key: Key) -> Result<ToSend, NotRead> {
        // Nobody closes it.
        let permit = Arc::clone(&self.one_reading).acquire_owned().await;
        let permit = permit.map_err(|_| NotRead::Spool)?;
        let read = self.step(Some(key), move |shared| shared.first_read(key, permit));
        read.await.map_err(|meaning| match meaning {
            Meaning::Stopped => NotRead::Spool,
            _ => NotRead::Record,
        })
    }

    async fn deliver(
        &self,
        mut record: ToSend,
        stop: &AtomicBool,
        out: &mut (impl AsyncWrite + Unpin + Send),
    ) -> Result<Option<Sent>, NotWhole> {
        let failed = |_| NotWhole::Stream;
        if stop.load(Ordering::Relaxed) {
            return Ok(None);
        }
        let deliver = mem::take(&mut record.deliver);
        out.write_all(&deliver).await.map_err(failed)?;
        while record.left > 0 {
            let key = record.sent.key;
            let read = self.step(Some(key), move |_| record.piece()).await;
            if read.as_ref().err() == Some(&Meaning::Stopped) {
                return Err(NotWhole::Spool);
            }
            // The last piece is never out here: the reader holds it back until the whole file is right.
            let going = read.ok().filter(|_| !stop.load(Ordering::Relaxed));
            let Some((back, frame)) = going else {
                let mut frame = Vec::new();
                let written = EdgeToVault::DeliverStop.write(&mut frame);
                written.map_err(|_| NotWhole::Record)?;
                out.write_all(&frame).await.map_err(failed)?;
                return Ok(None);
            };
            record = back;
            out.write_all(&frame).await.map_err(failed)?;
        }
        // Nothing is awaited behind the last write: an `Ack` that is faster than this return would end the link.
        Ok(Some(record.sent))
    }

    fn delivered(&self, mut sent: Sent) {
        if let Some(taken) = sent.taken.take() {
            let mut book = self.shared.book();
            book.offered.remove(&sent.key);
            book.owed.entry(sent.key).or_default();
            book.deletions.push_back((sent.key, taken));
            book.freed = true;
            drop(book);
            self.shared.to_work.notify_one();
        }
    }

    async fn stopped(&self) {
        self.shared.stop.raised().await;
    }

    fn key_bundle(&self, signed: &[u8]) {
        if let Some(keys) = &self.keys {
            keys.put(signed);
        }
    }

    fn directory(&self, signed: &[u8]) {
        self.directories.put(signed);
    }

    fn out_link(&self, up: bool) {
        self.pipe.link(up);
    }

    fn out_frame(&self, frame: &VaultToEdge<'_>) -> Result<(), FrameError> {
        self.pipe.frame(frame)
    }

    async fn out_room(&self) {
        self.pipe.room().await;
    }

    async fn out_next(&self) -> OutFrame {
        self.pipe.next().await
    }
}

#[cfg(test)]
mod tests;
