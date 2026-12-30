#![forbid(unsafe_code)]
//! Crash-safe ciphertext spool (spec B5.3): the write order, the two directories, what a start does, the
//! byte limit, the bytes of a record's file (SCR-044, SCR-056), and the commit of all records of a message (SCR-050).
//! The parts of a record are opaque ciphertext here.
//!
//! `tmp` holds what is being written and `ready` what is stored. A file in `ready` is never renamed: until
//! both directories were synced, a power cut could leave it in neither. Which records are taken, on their
//! way to the vault, is known in memory only. The calls block, on the disk and on each other.

mod budget;
mod error;
mod format;
mod fs;
mod list;
mod message;
mod name;
mod record;

#[cfg(test)]
mod fake;
#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::io::{self, Read};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::sync::{Mutex, MutexGuard};

pub use budget::Budget;
pub use error::Error;
#[doc(hidden)]
pub use format::{Checked, check};
pub use format::{Parts, VspHeader};
pub use list::ListName;
#[doc(hidden)]
pub use list::{encode_list, read_list};
pub use message::Message;
pub use name::Name;
pub use record::{Record, RecordWriter};

use fs::{Dir, Entry, Fs, NewFile, StdFs};

/// What [`Spool::open`] found.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Recovered {
    /// Records removed from `tmp`: their store never returned.
    pub removed: u64,
    /// Entries that are no records. They are left alone.
    pub foreign: u64,
    /// Records removed from `ready`: the store of their message never returned.
    pub taken_back: u64,
    /// Lists of a message that were not whole, removed from `tmp`. A crash alone leaves such a list only
    /// before a record of its message is in `ready`. After any other damage they can be there, and stay.
    pub broken_lists: u64,
}

/// The open spool. One process at a time holds it.
pub struct Spool {
    fs: Box<dyn Fs>,
    limit: u64,
    /// The bytes in the two directories. Raised before a write, lowered after a removal.
    used: AtomicU64,
    stopped: AtomicBool,
    /// The names of the taken records. The lock is held for every check of a name together with the change
    /// that relies on it, and for a rename together with its directory sync.
    taken: Mutex<BTreeSet<Name>>,
    /// Held for the sync of a directory. After one that failed, the next can report success for bytes that
    /// are lost, so none is made before the spool has stopped.
    syncing: Mutex<()>,
}

/// What an entry of a directory is, by its name and kind.
enum Found {
    Record(Name),
    List(ListName),
    Foreign,
}

impl Spool {
    /// Locks the directory `root`, takes back each message whose store did not return, removes the records in
    /// `tmp`, and counts the bytes in use. Every other record in `ready` can be taken, also one that was taken
    /// before.
    ///
    /// # Errors
    ///
    /// [`Error::Locked`] if the spool is open already, [`Error::BadDirectory`] if `tmp` or `ready` is
    /// missing, is no directory or is on another file system than the other. [`Error::UnreadableList`] names
    /// the file that an operator has to remove.
    pub fn open(root: &Path, limit_bytes: u64) -> Result<(Self, Recovered), Error> {
        Self::recover(Box::new(StdFs::lock(root)?), limit_bytes)
    }

    fn recover(fs: Box<dyn Fs>, limit: u64) -> Result<(Self, Recovered), Error> {
        let [tmp, ready] = Dir::ALL.map(|dir| fs.device(dir));
        let (tmp, ready) = (tmp?, ready?);
        if tmp.is_none() || tmp != ready {
            return Err(Error::BadDirectory);
        }
        let spool = Self {
            fs,
            limit,
            used: AtomicU64::new(0),
            stopped: AtomicBool::new(false),
            taken: Mutex::new(BTreeSet::new()),
            syncing: Mutex::new(()),
        };
        let mut found = Recovered::default();
        loop {
            let mut idle = true;
            for entry in spool.entries(Dir::Tmp)? {
                match entry? {
                    (Found::Record(name), _) => {
                        spool.fs.remove(Dir::Tmp, name.as_str())?;
                        found.removed += 1;
                    }
                    (Found::List(list), len) => spool.settle(list, len, &mut found)?,
                    (Found::Foreign, _) => continue,
                }
                idle = false;
            }
            // A listing can miss names while its directory changes, so only an idle pass is the last.
            if idle {
                break;
            }
        }
        let mut used = 0_u64;
        for dir in Dir::ALL {
            for entry in spool.entries(dir)? {
                let (entry, len) = entry?;
                used = used.saturating_add(len);
                if !matches!(entry, Found::Record(_)) {
                    found.foreign += 1;
                }
            }
        }
        spool.used.store(used, SeqCst);
        // Always, also if nothing was removed: a removed list that comes back would delete stored records.
        for dir in Dir::ALL {
            spool.sync_dir(dir)?;
        }
        Ok((spool, found))
    }

    /// Ends a list that a store left. As long as it was on the disk no `250` was sent for its records, so
    /// they are taken back. One that is not whole has no record in `ready`, unless it was damaged later.
    fn settle(&self, list: ListName, len: u64, found: &mut Recovered) -> Result<(), Error> {
        let open = || Ok(self.fs.open(Dir::Tmp, list.as_str())?);
        let mut budget = Budget::new(format::at_most(len, list::MAX_LEN));
        match read_list(open, len, list.first(), &mut budget) {
            Ok(names) => {
                for name in names {
                    if let Some(Entry::File(_)) = self.fs.stat(Dir::Ready, name.as_ref())? {
                        self.fs.remove(Dir::Ready, name.as_str())?;
                        found.taken_back += 1;
                    }
                }
                // Always: an earlier removal may still be unsynced, and the list is what finds it again.
                self.sync_dir(Dir::Ready)?;
            }
            Err(Error::Damaged) => found.broken_lists += 1,
            Err(Error::Io(error)) => return Err(Error::UnreadableList { list, error }),
            // What a full disk or a used-up quota became on the way here. The operator needs the name for it too.
            Err(Error::NoRoom) => {
                let error = io::ErrorKind::StorageFull.into();
                return Err(Error::UnreadableList { list, error });
            }
            Err(error) => return Err(error),
        }
        Ok(self.fs.remove(Dir::Tmp, list.as_str())?)
    }

    /// Starts a file of any bytes in `tmp`. The looks are part of the commit of a message: its list may name
    /// only records that its own store made. So the lock is held for them together with the creation.
    fn create_raw(&self, name: Name) -> Result<Writer<'_>, Error> {
        let _taken = self.taken()?;
        // A spool above its limit takes no record, not even an empty one.
        self.charge(0)?;
        for dir in Dir::ALL {
            self.must_be_free(dir, &name)?;
        }
        let file = self.fs.create(Dir::Tmp, name.as_str())?;
        Ok(Writer {
            file,
            entry: Unstored {
                spool: self,
                name,
                len: 0,
                done: false,
            },
        })
    }

    /// The names of the stored records that are not taken, in no order, read from the directory one at a
    /// time. A record that is stored or dropped meanwhile may be missing: list again.
    ///
    /// # Errors
    ///
    /// [`Error::Stopped`], or the directory cannot be read. Each item can fail in the same way.
    pub fn ready(&self) -> Result<impl Iterator<Item = Result<Name, Error>> + '_, Error> {
        self.running()?;
        let names = self.entries(Dir::Ready)?.filter_map(|entry| match entry {
            Ok((Found::Record(name), _)) => Some(Ok(name)),
            Ok(_) => None,
            Err(error) => Some(Err(error)),
        });
        Ok(names.filter_map(|name| {
            let free = name.and_then(|name| Ok((!self.taken()?.contains(&name)).then_some(name)));
            free.transpose()
        }))
    }

    /// Marks a stored record as taken. Dropping it ends the mark. Nothing changes on the disk.
    ///
    /// The marks have no bound of their own: there are as many as the caller holds.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] if no such record is stored, or it is taken already.
    pub fn take(&self, name: &Name) -> Result<Taken<'_>, Error> {
        let mut taken = self.taken()?;
        if taken.contains(name) {
            return Err(Error::NotFound);
        }
        let Some(Entry::File(len)) = self.fs.stat(Dir::Ready, name.as_ref())? else {
            return Err(Error::NotFound);
        };
        taken.insert(name.clone());
        Ok(Taken {
            mark: Mark {
                spool: self,
                name: name.clone(),
            },
            len,
        })
    }

    /// The bytes of all files in the two directories, those being written included.
    ///
    /// # Errors
    ///
    /// [`Error::Stopped`].
    pub fn used_bytes(&self) -> Result<u64, Error> {
        self.running()?;
        Ok(self.used.load(SeqCst))
    }

    #[must_use]
    pub fn limit_bytes(&self) -> u64 {
        self.limit
    }

    fn running(&self) -> Result<(), Error> {
        if self.stopped.load(SeqCst) {
            return Err(Error::Stopped);
        }
        Ok(())
    }

    fn stop(&self) {
        self.stopped.store(true, SeqCst);
    }

    fn taken(&self) -> Result<MutexGuard<'_, BTreeSet<Name>>, Error> {
        let guard = self.taken.lock().map_err(|_| Error::Stopped)?;
        self.running()?;
        Ok(guard)
    }

    /// Opens a stored record for reading.
    fn read(&self, name: &Name) -> Result<Reading<'_>, Error> {
        self.running()?;
        let file = self.fs.open(Dir::Ready, name.as_str())?;
        Ok(Reading { spool: self, file })
    }

    fn charge(&self, bytes: u64) -> Result<(), Error> {
        self.used
            .try_update(SeqCst, SeqCst, |used| {
                used.checked_add(bytes).filter(|sum| *sum <= self.limit)
            })
            .map(|_| ())
            .map_err(|_| Error::NoRoom)
    }

    fn release(&self, bytes: u64) {
        self.used
            .update(SeqCst, SeqCst, |used| used.saturating_sub(bytes));
    }

    fn must_be_free(&self, dir: Dir, name: &Name) -> Result<(), Error> {
        match self.fs.stat(dir, name.as_ref())? {
            Some(_) => Err(Error::NameTaken),
            None => Ok(()),
        }
    }

    /// After a failed sync nobody knows what is on the disk, so the spool stops.
    fn sync_dir(&self, dir: Dir) -> Result<(), Error> {
        let _syncing = self.syncing.lock().map_err(|_| Error::Stopped)?;
        self.running()?;
        self.fs.sync_dir(dir).map_err(|error| {
            self.stop();
            error.into()
        })
    }

    /// Everything in a directory, with its length. A list is one in `tmp` only.
    fn entries(
        &self,
        dir: Dir,
    ) -> Result<impl Iterator<Item = Result<(Found, u64), Error>> + '_, Error> {
        let names = self.fs.list(dir)?;
        Ok(names.filter_map(move |name| {
            let name = match name {
                Ok(name) => name,
                Err(error) => return Some(Err(error.into())),
            };
            let list = ListName::from_os(&name).filter(|_| dir == Dir::Tmp);
            Some(Ok(match (self.fs.stat(dir, &name), list) {
                (Ok(Some(Entry::File(len))), Some(list)) => (Found::List(list), len),
                (Ok(Some(Entry::File(len))), None) => (
                    Name::from_os(&name).map_or(Found::Foreign, Found::Record),
                    len,
                ),
                (Ok(Some(Entry::Other)), _) => (Found::Foreign, 0),
                // Gone since it was listed.
                (Ok(None), _) => return None,
                (Err(error), Some(list)) => {
                    return Some(Err(Error::UnreadableList { list, error }));
                }
                (Err(error), None) => return Some(Err(error.into())),
            }))
        }))
    }
}

/// A file that is being written. Dropping it removes what was written.
struct Writer<'a> {
    // Declared first, so that it is closed before its file is removed.
    file: Box<dyn NewFile>,
    entry: Unstored<'a>,
}

impl<'a> Writer<'a> {
    /// Adds a piece. A failure ends the file, so the writer comes back only after a success.
    fn add(self, bytes: &[u8]) -> Result<Self, Failure> {
        let Self {
            mut file,
            mut entry,
        } = self;
        let len = bytes.len() as u64;
        let written = entry.spool.running().and_then(|()| {
            entry.spool.charge(len)?;
            entry.len += len;
            Ok(file.write(bytes)?)
        });
        match written {
            Ok(()) => Ok(Self { file, entry }),
            Err(error) => {
                drop(file);
                Err(entry.fail(error))
            }
        }
    }

    /// Ends the file and removes it.
    fn fail(self, cause: Error) -> Failure {
        let Self { file, entry } = self;
        drop(file);
        entry.fail(cause)
    }

    /// Syncs the file. It is whole now, and still in `tmp`.
    fn finish(self) -> Result<Unstored<'a>, Failure> {
        let Self { mut file, entry } = self;
        let synced = entry.spool.running().and_then(|()| Ok(file.sync()?));
        drop(file);
        match synced {
            Ok(()) => Ok(entry),
            Err(error) => Err(entry.fail(error)),
        }
    }

    #[cfg(test)]
    fn write(self, bytes: &[u8]) -> Result<Self, Error> {
        self.add(bytes).map_err(|failure| failure.error)
    }

    #[cfg(test)]
    fn commit(self) -> Result<(), Error> {
        let entry = self.finish().map_err(|failure| failure.error)?;
        message::commit_one(entry)
    }
}

/// Why a file ended before it was stored.
struct Failure {
    /// What the caller has to know: the cause, or that the removal failed too.
    error: Error,
    /// The removal failed, so the file can still be there.
    left: bool,
}

/// A file in `tmp`. Its end is a rename to `ready` or a removal.
struct Unstored<'a> {
    spool: &'a Spool,
    name: Name,
    len: u64,
    done: bool,
}

impl Unstored<'_> {
    /// Renames the file to `ready`. The caller holds the lock and has looked there. After an error the file is
    /// still in `tmp`, or `done` is set and the spool has stopped.
    fn publish(&mut self) -> Result<(), Error> {
        let fs = &self.spool.fs;
        let renamed = fs.publish(self.name.as_str());
        // A rename can report an error although it was done. Only a name that is surely absent says no.
        self.done = renamed.is_ok() || !matches!(fs.stat(Dir::Ready, self.name.as_ref()), Ok(None));
        if renamed.is_err() && self.done {
            // What is on the disk stays there for the next start.
            self.spool.stop();
        }
        Ok(renamed?)
    }

    fn remove(&mut self) -> Result<(), Error> {
        self.done = true;
        self.spool.running()?;
        self.spool.fs.remove(Dir::Tmp, self.name.as_str())?;
        self.spool.release(self.len);
        Ok(())
    }

    /// Removes the file because of `cause`.
    fn fail(mut self, cause: Error) -> Failure {
        match self.remove() {
            Ok(()) => Failure {
                error: cause,
                left: false,
            },
            Err(error) => Failure { error, left: true },
        }
    }
}

impl Drop for Unstored<'_> {
    fn drop(&mut self) {
        if !self.done && self.remove().is_err() {
            self.spool.stop();
        }
    }
}

/// A record on its way to the vault. [`Taken::check`] gives its content. Dropping it lets it be taken again.
pub struct Taken<'a> {
    mark: Mark<'a>,
    len: u64,
}

impl<'a> Taken<'a> {
    /// The length of the whole file.
    #[must_use]
    pub fn len(&self) -> u64 {
        self.len
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn open(&self) -> Result<Reading<'a>, Error> {
        self.mark.spool.read(&self.mark.name)
    }

    /// Ends the record, after the vault's `Ack`. After a success it never comes back.
    ///
    /// # Errors
    ///
    /// The file could not be removed, and the record can be taken again. Or nobody knows whether it was
    /// removed, or the directory could not be synced, and the spool has stopped.
    pub fn remove(self) -> Result<(), Error> {
        let Self { mark, len } = self;
        let spool = mark.spool;
        // Declared after `mark`, so that the lock is free again when `mark` ends.
        let _taken = spool.taken()?;
        if let Err(error) = spool.fs.remove(Dir::Ready, mark.name.as_str()) {
            // A removal can report an error although it was done. The next start counts again.
            if !matches!(spool.fs.stat(Dir::Ready, mark.name.as_ref()), Ok(Some(_))) {
                spool.stop();
            }
            return Err(error.into());
        }
        spool.sync_dir(Dir::Ready)?;
        // Last: until the sync, a power cut could bring the file back.
        spool.release(len);
        Ok(())
    }
}

/// The bytes of a taken file, from the first on, until the spool stops.
struct Reading<'a> {
    spool: &'a Spool,
    file: Box<dyn Read + Send>,
}

impl Read for Reading<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.spool.running().map_err(io::Error::other)?;
        self.file.read(buffer)
    }
}

/// An entry in `Spool::taken`, for as long as this lives.
struct Mark<'a> {
    spool: &'a Spool,
    name: Name,
}

impl Drop for Mark<'_> {
    fn drop(&mut self) {
        // A broken lock has stopped the spool, and then no mark matters.
        if let Ok(mut taken) = self.spool.taken.lock() {
            taken.remove(&self.name);
        }
    }
}
