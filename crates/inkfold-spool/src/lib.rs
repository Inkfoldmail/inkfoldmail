#![forbid(unsafe_code)]
//! Crash-safe ciphertext spool (spec B5.3): the write order, the three directories, recovery at a start
//! and the byte limit. A record is opaque bytes here.
//!
//! `tmp` holds what is being written, `ready` what is stored, `inflight` what is on its way to the vault.
//! The calls block, on the disk and on each other.

mod error;
mod fs;
mod name;

#[cfg(test)]
mod fake;
#[cfg(test)]
mod tests;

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
    /// Records moved from `inflight` back to `ready`: their removal never returned.
    pub returned: u64,
    /// Records left in `inflight` because `ready` has the same name. This should not happen. Such a name
    /// can be neither taken nor stored.
    pub in_two_places: u64,
    /// Entries that are no records. They are left alone.
    pub foreign: u64,
}

/// The open spool. One process at a time holds it.
pub struct Spool {
    fs: Box<dyn Fs>,
    limit: u64,
    /// The bytes in the three directories. Raised before a write, lowered after a removal.
    used: AtomicU64,
    stopped: AtomicBool,
    /// Held for every check of a name together with the change that relies on it, and for a rename
    /// together with its directory sync.
    names: Mutex<()>,
}

impl Spool {
    /// Locks the directory `root`, repairs what a crash left, and counts the bytes in use.
    ///
    /// # Errors
    ///
    /// [`Error::Locked`] if the spool is open already, [`Error::BadDirectory`] if `tmp`, `ready` or
    /// `inflight` is missing, is no directory or is on another file system than the others.
    pub fn open(root: &Path, limit_bytes: u64) -> Result<(Self, Recovered), Error> {
        Self::recover(Box::new(StdFs::lock(root)?), limit_bytes)
    }

    fn recover(fs: Box<dyn Fs>, limit: u64) -> Result<(Self, Recovered), Error> {
        let [tmp, ready, inflight] = Dir::ALL.map(|dir| fs.device(dir));
        let (tmp, ready, inflight) = (tmp?, ready?, inflight?);
        if tmp.is_none() || tmp != ready || tmp != inflight {
            return Err(Error::BadDirectory);
        }
        let spool = Self {
            fs,
            limit,
            used: AtomicU64::new(0),
            stopped: AtomicBool::new(false),
            names: Mutex::new(()),
        };
        let mut found = Recovered {
            removed: spool.clear(Dir::Tmp, |name| {
                spool.fs.remove(Dir::Tmp, name.as_str())?;
                Ok(true)
            })?,
            returned: spool.clear(Dir::Inflight, |name| {
                match spool.rename(Dir::Inflight, Dir::Ready, name) {
                    Err(Error::NameTaken) => Ok(false),
                    moved => moved.map(|()| true),
                }
            })?,
            ..Recovered::default()
        };
        let mut used = 0_u64;
        for dir in Dir::ALL {
            for entry in spool.entries(dir)? {
                let (record, len) = entry?;
                used = used.saturating_add(len);
                match record {
                    None => found.foreign += 1,
                    Some(_) if dir == Dir::Inflight => found.in_two_places += 1,
                    Some(_) => {}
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
    /// [`Error::NameTaken`] if a record of that name is being written, is stored or is taken.
    pub fn create(&self, name: Name) -> Result<Writer<'_>, Error> {
        let _names = self.names()?;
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

    /// The names of the stored records, in no order, read from the directory one at a time. A record that
    /// is stored, taken or put back meanwhile may be missing: list again.
    ///
    /// # Errors
    ///
    /// [`Error::Stopped`], or the directory cannot be read. Each item can fail in the same way.
    pub fn ready(&self) -> Result<impl Iterator<Item = Result<Name, Error>> + '_, Error> {
        self.running()?;
        Ok(self.entries(Dir::Ready)?.filter_map(|entry| {
            match self.running().and(entry) {
                Ok((name, _)) => name.map(Ok),
                Err(error) => Some(Err(error)),
            }
        }))
    }

    /// Moves a stored record to `inflight` and opens it. Dropping it moves it back.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] if no such record is stored, or it is taken already. [`Error::NameTaken`] for a
    /// record that [`Recovered::in_two_places`] counts.
    pub fn take(&self, name: &Name) -> Result<Taken<'_>, Error> {
        let _names = self.names()?;
        let Some(Entry::File(len)) = self.fs.stat(Dir::Ready, name.as_ref())? else {
            return Err(Error::NotFound);
        };
        let file = self.fs.open(Dir::Ready, name.as_str())?;
        self.rename(Dir::Ready, Dir::Inflight, name)?;
        Ok(Taken {
            file,
            entry: Unacked {
                spool: self,
                name: name.clone(),
                len,
                done: false,
            },
        })
    }

    /// The bytes of all files in the three directories, those being written included.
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

    fn names(&self) -> Result<MutexGuard<'_, ()>, Error> {
        let guard = self.names.lock().map_err(|_| Error::Stopped)?;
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

    /// Never replaces a file. The caller holds `names`, or is the only one with the spool.
    fn rename(&self, from: Dir, to: Dir, name: &Name) -> Result<(), Error> {
        self.must_be_free(to, name)?;
        Ok(self.fs.rename(from, to, name.as_str())?)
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

    /// Calls `act` on the records of a directory and counts those it moved away.
    fn clear(
        &self,
        dir: Dir,
        act: impl Fn(&Name) -> Result<bool, Error>,
    ) -> Result<u64, Error> {
        let mut total = 0;
        loop {
            let mut moved = 0;
            for entry in self.entries(dir)? {
                if let (Some(name), _) = entry?
                    && act(&name)?
                {
                    moved += 1;
                }
            }
            // A listing can miss names while its directory changes, so only an idle pass is the last.
            if moved == 0 {
                return Ok(total);
            }
            total += moved;
        }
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
    /// [`Error::NoRoom`] if the piece would pass the limit or the disk is full.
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
    /// stored, but if a directory could not be synced the spool has stopped, and the record may be there
    /// at the next start.
    ///
    /// # Errors
    ///
    /// A step failed. It is not tried again.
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
        let _names = spool.names()?;
        if let Err(error) = spool.rename(Dir::Tmp, Dir::Ready, &entry.name) {
            return Err(entry.fail(error));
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

/// A record on its way to the vault. Reading it gives its bytes; dropping it puts it back into `ready`.
pub struct Taken<'a> {
    // Declared first, so that it is closed before its file is moved or removed.
    file: Box<dyn Read + Send>,
    entry: Unacked<'a>,
}

impl Taken<'_> {
    #[must_use]
    pub fn len(&self) -> u64 {
        self.entry.len
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Ends the record, after the vault's `Ack`. After a success it never comes back.
    ///
    /// # Errors
    ///
    /// The file could not be removed, and the record is in `ready` again; or the directory could not be
    /// synced, and the spool has stopped.
    pub fn remove(self) -> Result<(), Error> {
        let Self { file, mut entry } = self;
        drop(file);
        let spool = entry.spool;
        // Declared after `entry`, so that it is free again when `entry` puts the record back.
        let _names = spool.names()?;
        spool.fs.remove(Dir::Inflight, entry.name.as_str())?;
        entry.done = true;
        spool.sync_dir(Dir::Inflight)?;
        spool.release(entry.len);
        Ok(())
    }
}

impl Read for Taken<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.entry.spool.running().map_err(io::Error::other)?;
        self.file.read(buffer)
    }
}

/// A file in `inflight`. Its end is a removal or a rename back to `ready`.
struct Unacked<'a> {
    spool: &'a Spool,
    name: Name,
    len: u64,
    done: bool,
}

impl Drop for Unacked<'_> {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        let back = self
            .spool
            .names()
            .and_then(|_names| self.spool.rename(Dir::Inflight, Dir::Ready, &self.name));
        if back.is_err() {
            self.spool.stop();
        }
    }
}
