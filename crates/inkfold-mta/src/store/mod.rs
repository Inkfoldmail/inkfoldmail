//! The store of `edge-out` on disk (SCR-097, card T23d): the sealed messages, their journals, and what a start does
//! with both.
//!
//! In the root are the file `store` and two directories: `tmp` holds what is being written, and `ready` the accepted
//! messages. Each has a parcel (the sealed bytes) and a journal (a head, and one [`Line`] for each fact); a journal
//! that was found damaged has a mark, and its answer is [`End::Lost`] from then on.
//!
//! The calls block, on the disk and on each other. There is no clock here, no random source and no log line. After a
//! failure that leaves the disk unknown the store stops: every call says [`Error::Stopped`] until it is opened again.

mod budget;
mod error;
mod fs;
mod journal;
mod make;
mod name;
mod start;
mod take;

#[cfg(test)]
mod fake;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::io::{ErrorKind, Read};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Mutex, MutexGuard};

use blake3::Hasher;

pub use budget::Budget;
pub use error::Error;
#[doc(hidden)]
pub use error::Unread;
pub use journal::{Head, Line, MAX_LINES, MAX_PARCEL};
#[doc(hidden)]
pub use journal::{Journal, Stored, read_journal};
pub use make::create;
pub use name::{FileName, Id, StoredFile};
pub use start::{Found, Waiting, mark};
pub use take::{ParcelWriter, Submit, Unaccepted};

use crate::queue::{End, Fact};
use fs::{Dir, Entry, Fs, StdFs};
use journal::Progress;
use name::Kind;

/// Two days: the daily count needs the journals of a day in any time zone (SCR-005, section 1).
const DAILY_COUNT: u64 = 172_800;
/// A damaged journal and its mark stay for 21 days after the damage was found.
const DAMAGE_KEPT: u64 = 1_814_400;
/// Each submission is reckoned with this many entries, so that the store does not reach the limit by its own work.
const ENTRIES_EACH: u64 = 3;

/// The caller's limits. The store has no default for any of them. All but `lines` refuse a new submission and nothing
/// else.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The bytes of all parcels.
    pub parcel_bytes: u64,
    /// The bytes of the parcels of one account.
    pub account_parcel_bytes: u64,
    /// The submissions of one account that have no `OutDone`.
    pub account_journals: u64,
    /// The bytes of all journals.
    pub journal_bytes: u64,
    /// The entries of `tmp` and `ready` together. A start that finds more does not open.
    pub entries: u64,
    /// The lines of one journal. A value above [`MAX_LINES`] counts as that.
    pub lines: u32,
}

/// What the store says about an id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    Unknown,
    /// Accepted under this number, and not ended.
    Accepted(u64),
    Final(End),
}

/// The open store. One process at a time holds it.
pub struct Store {
    fs: Box<dyn Fs>,
    name: [u8; 16],
    limits: Limits,
    stopped: AtomicBool,
    /// Held for every change of a stored file and for every sync of a directory. After a sync that failed, the next
    /// can report success for bytes that are lost, so none is made before the store has stopped.
    state: Mutex<State>,
}

struct State {
    submissions: BTreeMap<Id, Submission>,
    /// The highest number of a journal or a mark.
    highest: u64,
    /// Entries of `tmp` that are not the store's.
    foreign: u64,
    /// One body at a time.
    taking: bool,
}

struct Submission {
    number: u64,
    /// The length of the parcel, until its removal is synced.
    parcel: Option<u64>,
    record: Record,
}

enum Record {
    Journal {
        journal: Box<Journal>,
        /// Whether what a start has read was synced after that start.
        synced: bool,
    },
    Marked {
        /// The length of the damaged journal, if there still is one.
        journal: Option<u64>,
        found: u64,
        /// Kept in memory only: nothing is appended to a damaged journal.
        out_done: bool,
    },
}

impl Submission {
    fn end(&self) -> Option<End> {
        match &self.record {
            Record::Journal { journal, .. } => match journal.progress {
                Progress::Open { .. } => None,
                Progress::Ended { end, .. } => Some(end),
            },
            Record::Marked { .. } => Some(End::Lost),
        }
    }

    fn out_done(&self) -> bool {
        match &self.record {
            Record::Journal { journal, .. } => {
                matches!(journal.progress, Progress::Ended { out_done: true, .. })
            }
            Record::Marked { out_done, .. } => *out_done,
        }
    }

    fn journal_len(&self) -> u64 {
        match &self.record {
            Record::Journal { journal, .. } => journal.len(),
            Record::Marked { journal, .. } => journal.unwrap_or(0),
        }
    }

    /// Whether the times of SCR-097, section 5, are over.
    fn is_old(&self, now: u64) -> bool {
        match &self.record {
            Record::Journal { journal, .. } => {
                now >= journal.head.key_ends
                    && now >= journal.head.accepted.saturating_add(DAILY_COUNT)
            }
            Record::Marked { found, .. } => now >= found.saturating_add(DAMAGE_KEPT),
        }
    }
}

impl Store {
    /// Locks the directory `root`, checks every name, journal and mark, takes back what was never accepted, and gives
    /// damaged journals a mark with the time `now`, in seconds since 1970 UTC.
    ///
    /// # Errors
    ///
    /// The store does not open, and nothing that was accepted has changed. [`Error::NewerFile`] and
    /// [`Error::Unreadable`] name a file for which [`mark`] is the way out.
    pub fn open(root: &Path, limits: Limits, now: u64) -> Result<(Self, Found), Error> {
        start::start(Box::new(StdFs::lock(root)?), limits, now)
    }

    /// The store's name: the 16 bytes that [`create`] was given.
    #[must_use]
    pub fn name(&self) -> [u8; 16] {
        self.name
    }

    /// The highest number that was given out, or 0. A new submission has it only once it is accepted.
    ///
    /// # Errors
    ///
    /// [`Error::Stopped`].
    pub fn highest(&self) -> Result<u64, Error> {
        Ok(self.running()?.highest)
    }

    /// What is known about a submission. Safe to pass on: it does not rest on anything that a power cut can take back.
    ///
    /// # Errors
    ///
    /// The store has stopped, now or before.
    pub fn answer(&self, id: &Id) -> Result<Answer, Error> {
        let mut state = self.running()?;
        let Some(submission) = state.submissions.get_mut(id) else {
            return Ok(Answer::Unknown);
        };
        self.settle(id, submission)?;
        Ok(match submission.end() {
            None => Answer::Accepted(submission.number),
            Some(end) => Answer::Final(end),
        })
    }

    /// The final codes without an `OutDone`. Each is as safe to pass on as [`Store::answer`].
    ///
    /// # Errors
    ///
    /// As [`Store::answer`], and each item in the same way.
    pub fn unconfirmed(
        &self,
    ) -> Result<impl Iterator<Item = Result<(Id, End), Error>> + '_, Error> {
        let state = self.running()?;
        let ids: Vec<Id> = state
            .submissions
            .iter()
            .filter(|(_, submission)| submission.end().is_some() && !submission.out_done())
            .map(|(id, _)| *id)
            .collect();
        drop(state);
        Ok(ids.into_iter().filter_map(|id| match self.answer(&id) {
            Ok(Answer::Final(end)) => Some(Ok((id, end))),
            Ok(_) => None,
            Err(error) => Some(Err(error)),
        }))
    }

    /// The time of acceptance, the account and the number of recipients of each journal that can be read, for the
    /// daily count.
    ///
    /// # Errors
    ///
    /// [`Error::Stopped`].
    pub fn accepted(&self) -> Result<Vec<(u64, [u8; 16], u8)>, Error> {
        let state = self.running()?;
        let journals = state.submissions.values().filter_map(|submission| {
            let Record::Journal { journal, .. } = &submission.record else {
                return None;
            };
            let Head { ref name, .. } = journal.head;
            Some((
                journal.head.accepted,
                name.id.account,
                journal.head.recipients,
            ))
        });
        Ok(journals.collect())
    }

    /// Appends one line and syncs it. Gives the line as a start would read it back, ages in whole seconds: that is
    /// what [`crate::queue::Queue::apply`] has to get, so that a running queue and one built again are equal.
    ///
    /// The `OutDone` of a submission with a mark is kept in memory only.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`], [`Error::BadLine`] and [`Error::JournalFull`]: nothing was written. After any other the
    /// store has stopped, and the line may be there or not.
    pub fn append(&self, id: &Id, line: &Line) -> Result<Line, Error> {
        let mut state = self.running()?;
        let submission = state.submissions.get_mut(id).ok_or(Error::NotFound)?;
        let file = FileName {
            number: submission.number,
            id: *id,
        }
        .file(Kind::Journal);
        let (journal, synced) = match &mut submission.record {
            Record::Journal { journal, synced } => (journal, synced),
            Record::Marked { out_done, .. } => {
                if *line != Line::OutDone || *out_done {
                    return Err(Error::BadLine);
                }
                *out_done = true;
                return Ok(Line::OutDone);
            }
        };
        if let (Line::BeforeDot(places), Progress::Open { queue, .. }) = (line, &journal.progress) {
            // The only line that could follow is a result for a recipient that takes none.
            let pending = queue.pending();
            if !places.iter().all(|place| pending.contains(place)) {
                return Err(Error::BadLine);
            }
        }
        let (next, bytes, stored) = journal.with(line).ok_or(Error::BadLine)?;
        self.must_fit(journal, line)?;
        self.or_stop(self.fs.append(Dir::Ready, &file).and_then(|mut file| {
            file.write(&bytes)?;
            file.sync()
        }))?;
        **journal = next;
        *synced = true;
        Ok(stored)
    }

    /// The last three places are kept for a result, the end and `OutDone`.
    fn must_fit(&self, journal: &Journal, line: &Line) -> Result<(), Error> {
        let limit = self.limits.lines.min(MAX_LINES);
        let has_open_dot = matches!(&journal.progress, Progress::Open { before_dot, .. } if !before_dot.is_empty());
        // A journal that is past the caller's limit already can still be ended.
        let (most, places) = match line {
            Line::OutDone => (MAX_LINES, 1),
            Line::Fact(Fact::Ended(_)) => (MAX_LINES, 2),
            Line::Fact(Fact::Attempted { .. }) if has_open_dot => (MAX_LINES, 3),
            Line::Fact(Fact::Attempted { .. }) => (limit, 3),
            _ => (limit, 4),
        };
        if journal.lines + places > most {
            return Err(Error::JournalFull);
        }
        Ok(())
    }

    /// Opens the sealed message of a submission that has not ended.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] if there is no such submission or it has ended. [`Error::Damaged`] if the parcel is missing
    /// or has another length: the caller then records [`End::Lost`], unless the queue knows the end.
    pub fn parcel(&self, id: &Id) -> Result<Parcel<'_>, Error> {
        let state = self.running()?;
        let open = state.submissions.get(id).filter(|it| it.end().is_none());
        let Some(Record::Journal { journal, .. }) = open.map(|it| &it.record) else {
            return Err(Error::NotFound);
        };
        self.open_parcel(
            Dir::Ready,
            &journal.head.name,
            journal.head.size,
            journal.head.parcel,
        )
    }

    fn open_parcel(
        &self,
        dir: Dir,
        name: &FileName,
        size: u32,
        hash: [u8; 32],
    ) -> Result<Parcel<'_>, Error> {
        let name = name.file(Kind::Parcel);
        if self.fs.stat(dir, name.as_ref())? != Some(Entry::File(size.into())) {
            return Err(Error::Damaged);
        }
        Ok(Parcel {
            store: self,
            file: self.fs.open(dir, &name)?,
            hash: Hasher::new(),
            expected: hash,
            left: size,
            damaged: false,
        })
    }

    /// Removes the parcels of the submissions that have ended, and the journals and marks whose time is over at `now`,
    /// in seconds since 1970 UTC. A parcel uses up its limit until this is called.
    ///
    /// # Errors
    ///
    /// The store has stopped, now or before.
    pub fn remove_old(&self, now: u64) -> Result<(), Error> {
        let mut state = self.running()?;
        let state = &mut *state;
        let ready = |remove: Vec<String>| {
            if remove.is_empty() {
                return Ok(());
            }
            for file in remove {
                self.or_stop(self.fs.remove(Dir::Ready, &file))?;
            }
            self.or_stop(self.fs.sync_dir(Dir::Ready))
        };
        let name = |id: &Id, submission: &Submission| FileName {
            number: submission.number,
            id: *id,
        };

        let mut parcels = Vec::new();
        for (id, submission) in &mut state.submissions {
            if submission.parcel.is_some() && submission.end().is_some() {
                self.settle(id, submission)?;
                parcels.push(name(id, submission).file(Kind::Parcel));
            }
        }
        ready(parcels)?;
        for submission in state.submissions.values_mut() {
            if submission.end().is_some() {
                submission.parcel = None;
            }
        }

        // The journals go before the marks: a damaged journal without its mark would get a new date.
        let (mut old, mut journals, mut marks) = (Vec::new(), Vec::new(), Vec::new());
        for (id, submission) in &mut state.submissions {
            if !submission.out_done()
                || submission.number == state.highest
                || !submission.is_old(now)
            {
                continue;
            }
            self.settle(id, submission)?;
            old.push(*id);
            let name = name(id, submission);
            // Not its length: a damaged journal can be empty.
            if !matches!(submission.record, Record::Marked { journal: None, .. }) {
                journals.push(name.file(Kind::Journal));
            }
            if matches!(submission.record, Record::Marked { .. }) {
                marks.push(name.file(Kind::Mark));
            }
        }
        ready(journals)?;
        ready(marks)?;
        for id in old {
            state.submissions.remove(&id);
        }
        Ok(())
    }

    /// Syncs a journal that was read at the start, once. A line of it can be there that was never known to be safe.
    fn settle(&self, id: &Id, submission: &mut Submission) -> Result<(), Error> {
        let Record::Journal { synced, .. } = &mut submission.record else {
            return Ok(());
        };
        if !*synced {
            let name = FileName {
                number: submission.number,
                id: *id,
            };
            self.or_stop(sync_journal(&*self.fs, &name))?;
            *synced = true;
        }
        Ok(())
    }

    fn running(&self) -> Result<MutexGuard<'_, State>, Error> {
        let guard = self.state.lock().map_err(|_| Error::Stopped)?;
        self.must_run()?;
        Ok(guard)
    }

    fn must_run(&self) -> Result<(), Error> {
        if self.stopped.load(SeqCst) {
            return Err(Error::Stopped);
        }
        Ok(())
    }

    fn stop(&self) {
        self.stopped.store(true, SeqCst);
    }

    fn or_stop<T>(&self, result: std::io::Result<T>) -> Result<T, Error> {
        result.map_err(|error| {
            self.stop();
            error.into()
        })
    }
}

fn sync_journal(fs: &dyn Fs, name: &FileName) -> std::io::Result<()> {
    fs.append(Dir::Ready, &name.file(Kind::Journal))?.sync()
}

/// Makes a file in `tmp` and syncs it.
fn write_new(fs: &dyn Fs, name: &str, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = fs.create(Dir::Tmp, name)?;
    file.write(bytes)?;
    file.sync()
}

/// The sealed bytes of a message. The last piece comes out only behind the right hash.
pub struct Parcel<'a> {
    store: &'a Store,
    file: Box<dyn Read + Send>,
    hash: Hasher,
    expected: [u8; 32],
    left: u32,
    damaged: bool,
}

impl Parcel<'_> {
    /// Reads the next piece into `buffer` and returns its length: 0 at the end, or for an empty buffer.
    ///
    /// # Errors
    ///
    /// [`Error::Damaged`] if these are not the bytes that were accepted, and again at every later read. The last piece
    /// then stays back, and `buffer` holds nothing of it. Any other error says nothing about the parcel.
    pub fn read(&mut self, buffer: &mut [u8]) -> Result<usize, Error> {
        self.store.must_run()?;
        if self.damaged {
            return Err(Error::Damaged);
        }
        let most = usize::try_from(self.left).map_or(buffer.len(), |left| left.min(buffer.len()));
        let buffer = &mut buffer[..most];
        if buffer.is_empty() {
            return Ok(0);
        }
        let read = loop {
            match self.file.read(buffer) {
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                read => break read?,
            }
        };
        self.hash.update(&buffer[..read]);
        // `read` is not above `left`, so the conversion holds.
        self.left -= u32::try_from(read).unwrap_or(self.left);
        if read == 0 || self.left == 0 && self.hash.finalize() != self.expected {
            self.damaged = true;
            buffer.fill(0);
            return Err(Error::Damaged);
        }
        Ok(read)
    }
}
