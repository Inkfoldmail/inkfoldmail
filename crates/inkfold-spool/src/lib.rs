#![forbid(unsafe_code)]
//! Crash-safe ciphertext spool (spec B5.3): the write order, the two directories, what a start does, and
//! the byte limit. A record is opaque bytes here.
//!
//! `tmp` holds what is being written and `ready` what is stored. A file in `ready` is never renamed: until
//! both directories were synced, a power cut could leave it in neither. Which records are taken, on their
//! way to the vault, is known in memory only. The calls block, on the disk and on each other.

mod error;
mod fs;
mod name;

#[cfg(test)]
mod fake;
#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::io::{self, Read};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::sync::{Mutex, MutexGuard};

pub use error::Error;
pub use name::Name;

use fs::{Dir, Entry, Fs, NewFile, StdFs};

/// What [`Spool::open`] found.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Recovered {
    /// Records removed from `tmp`: their store never returned.
    pub removed: u64,
    /// Entries that are no records. They are left alone.
    pub foreign: u64,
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
}

impl Spool {
    /// Locks the directory `root`, removes the records in `tmp`, and counts the bytes in use. Every record
    /// in `ready` can be taken, also one that was taken before.
    ///
    /// # Errors
    ///
    /// [`Error::Locked`] if the spool is open already, [`Error::BadDirectory`] if `tmp` or `ready` is
    /// missing, is no directory or is on another file system than the other.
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
        };
        let mut found = Recovered::default();
        loop {
            let before = found.removed;
            for entry in spool.entries(Dir::Tmp)? {
                if let (Some(name), _) = entry? {
                    spool.fs.remove(Dir::Tmp, name.as_str())?;
                    found.removed += 1;
                }
            }
            // A listing can miss names while its directory changes, so only an idle pass is the last.
            if found.removed == before {
                break;
            }
        }
        let mut used = 0_u64;
        for dir in Dir::ALL {
            for entry in spool.entries(dir)? {
                let (record, len) = entry?;
                used = used.saturating_add(len);
                if record.is_none() {
                    found.foreign += 1;
                }
            }
        }
        spool.used.store(used, SeqCst);
        for dir in Dir::ALL {
            spool.sync_dir(dir)?;
        }
        Ok((spool, found))
    }

    /// Starts a record. Nothing is stored before [`Writer::commit`] returns.
    ///
    /// # Errors
    ///
    /// [`Error::NameTaken`] if a record of that name is being written or is stored.
    pub fn create(&self, name: Name) -> Result<Writer<'_>, Error> {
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
            Ok((name, _)) => name.map(Ok),
            Err(error) => Some(Err(error)),
        });
        Ok(names.filter_map(|name| {
            let free = name.and_then(|name| Ok((!self.taken()?.contains(&name)).then_some(name)));
            free.transpose()
        }))
    }

    /// Marks a stored record as taken and opens it. Dropping it ends the mark. Nothing changes on the disk.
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
        let file = self.fs.open(Dir::Ready, name.as_str())?;
        taken.insert(name.clone());
        Ok(Taken {
            file,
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
        self.fs.sync_dir(dir).map_err(|error| {
            self.stop();
            error.into()
        })
    }

    /// Everything in a directory, with its length: `Some` for a record, `None` for anything else.
    fn entries(
        &self,
        dir: Dir,
    ) -> Result<impl Iterator<Item = Result<(Option<Name>, u64), Error>> + '_, Error> {
        let names = self.fs.list(dir)?;
        Ok(names.filter_map(move |name| {
            let found = name.and_then(|name| Ok((self.fs.stat(dir, &name)?, name)));
            match found {
                Ok((Some(Entry::File(len)), name)) => Some(Ok((Name::from_os(&name), len))),
                Ok((Some(Entry::Other), _)) => Some(Ok((None, 0))),
                // Gone since it was listed.
                Ok((None, _)) => None,
                Err(error) => Some(Err(error.into())),
            }
        }))
    }
}

/// A record that is being written. Dropping it before [`Writer::commit`] removes what was written.
pub struct Writer<'a> {
    // Declared first, so that it is closed before its file is removed.
    file: Box<dyn NewFile>,
    entry: Unstored<'a>,
}

impl Writer<'_> {
    /// Adds a piece. A failure ends the record, so the writer comes back only after a success.
    ///
    /// # Errors
    ///
    /// [`Error::NoRoom`] if the piece would pass the limit or the disk is full. If the file cannot be
    /// removed after a failure, the caller gets that error, and the bytes stay counted until the next start
    /// empties `tmp`, even if the file is gone. The limit then errs on the safe side.
    pub fn write(self, bytes: &[u8]) -> Result<Self, Error> {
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

    /// Stores the record: only after a success is it safe to tell the sender so. After an error it is not
    /// stored, unless the spool has stopped: then the record may be there at the next start.
    ///
    /// # Errors
    ///
    /// A step failed. It is not tried again. [`Error::NameTaken`] if `ready` has the name: a store never
    /// replaces a file.
    pub fn commit(self) -> Result<(), Error> {
        let Self {
            mut file,
            mut entry,
        } = self;
        let spool = entry.spool;
        let synced = spool.running().and_then(|()| Ok(file.sync()?));
        drop(file);
        if let Err(error) = synced {
            return Err(entry.fail(error));
        }
        let _taken = spool.taken()?;
        // Nothing is renamed yet: dropping `entry` removes the file, or stops the spool.
        spool.must_be_free(Dir::Ready, &entry.name)?;
        if let Err(error) = spool.fs.publish(entry.name.as_str()) {
            // A rename can report an error although it was done. Only a name that is surely absent says no.
            if matches!(spool.fs.stat(Dir::Ready, entry.name.as_ref()), Ok(None)) {
                return Err(entry.fail(error.into()));
            }
            // What is on the disk stays there for the next start.
            entry.done = true;
            spool.stop();
            return Err(error.into());
        }
        entry.done = true;
        spool.sync_dir(Dir::Ready)
    }
}

/// A file in `tmp`. Its end is a rename to `ready` or a removal.
struct Unstored<'a> {
    spool: &'a Spool,
    name: Name,
    len: u64,
    done: bool,
}

impl Unstored<'_> {
    fn remove(&mut self) -> Result<(), Error> {
        self.done = true;
        self.spool.running()?;
        self.spool.fs.remove(Dir::Tmp, self.name.as_str())?;
        self.spool.release(self.len);
        Ok(())
    }

    /// Removes the file and returns what the caller has to know: `cause`, or that the removal failed too.
    fn fail(mut self, cause: Error) -> Error {
        self.remove().err().unwrap_or(cause)
    }
}

impl Drop for Unstored<'_> {
    fn drop(&mut self) {
        if !self.done && self.remove().is_err() {
            self.spool.stop();
        }
    }
}

/// A record on its way to the vault. Reading it gives its bytes. Dropping it lets it be taken again.
pub struct Taken<'a> {
    file: Box<dyn Read + Send>,
    mark: Mark<'a>,
    len: u64,
}

impl Taken<'_> {
    #[must_use]
    pub fn len(&self) -> u64 {
        self.len
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Ends the record, after the vault's `Ack`. After a success it never comes back.
    ///
    /// # Errors
    ///
    /// The file could not be removed, and the record can be taken again. Or nobody knows whether it was
    /// removed, or the directory could not be synced, and the spool has stopped.
    pub fn remove(self) -> Result<(), Error> {
        let Self { file, mark, len } = self;
        drop(file);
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

impl Read for Taken<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.mark.spool.running().map_err(io::Error::other)?;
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
