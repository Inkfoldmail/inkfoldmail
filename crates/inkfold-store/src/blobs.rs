use std::ffi::OsString;
use std::io::{self, ErrorKind, Read};
use std::iter;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use crate::disk::{Disk, NewFile, OsDisk, Stat};
use crate::names::{self, AccountPaths, BlobPaths};
use crate::{AccountUuid, BlobId, Budget, StoreError};

#[cfg(test)]
mod files;
#[cfg(test)]
pub(crate) mod model;
#[cfg(test)]
mod tests;

const PIECE: usize = 0x1_0000;
/// B5.5: an orphan blob is removed "after 1 hour".
const LEFTOVER_AGE: Duration = Duration::from_hours(1);

/// Held between the check that a final name is free and the rename to it.
static RENAMING: Mutex<()> = Mutex::new(());

/// The encrypted message bodies of every account (spec B5.5).
///
/// Step 1 of the commit protocol is `put_tmp`, then `commit`. The caller calls `commit` only after its own
/// `put_tmp` of that id returned success: the store does not remember which temporary files are whole.
pub(crate) trait BlobStore: Send + Sync {
    /// Writes a new temporary file and syncs it. On an error nothing is kept.
    ///
    /// # Errors
    /// [`StoreError::BlobExists`] if a temporary file of this id is there, which is then not touched.
    fn put_tmp(
        &self,
        a: AccountUuid,
        b: BlobId,
        r: &mut dyn Read,
        budget: &mut Budget,
    ) -> Result<(), StoreError>;

    /// Gives the temporary file its final name. After success the whole blob is on the disk.
    ///
    /// # Errors
    /// [`StoreError::BlobExists`] changes nothing, and [`StoreError::NoSuchBlob`] may leave empty directories.
    /// After any other error the caller must treat the blob as not stored, also when [`get`](Self::get)
    /// finds it, and must not delete it: the name may be taken by another blob. If the file has its final name
    /// by then, `commit` tries to remove it. If not, the temporary file stays, for the caller to remove.
    fn commit(&self, a: AccountUuid, b: BlobId) -> Result<(), StoreError>;

    /// Opens a committed blob, and gives its length.
    ///
    /// # Errors
    /// [`StoreError::NoSuchBlob`] also while the blob is only a temporary file.
    fn get(&self, a: AccountUuid, b: BlobId) -> Result<(u64, Box<dyn Read + Send>), StoreError>;

    /// Removes a committed blob for good. One that is not there is a success, so that the call can be
    /// repeated.
    ///
    /// # Errors
    /// After an error the blob may be there or not.
    fn delete(&self, a: AccountUuid, b: BlobId) -> Result<(), StoreError>;
}

/// The blobs as files below `<data>/accounts/<uuid>/blobs`.
///
/// It never makes the directory of an account, so a late write cannot bring a deleted account back. Only
/// one process may write below `<data>`: `vault-core` (spec B3.1).
pub(crate) struct FsBlobStore {
    data: PathBuf,
    disk: Box<dyn Disk>,
}

/// What a sweep did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Swept {
    /// Committed blobs deleted.
    pub(crate) blobs: u64,
    /// Temporary files deleted.
    pub(crate) temporary: u64,
    /// Files and directories that this crate did not name. They were left alone.
    pub(crate) unknown: u64,
}

struct Entry {
    name: OsString,
    path: PathBuf,
    stat: Stat,
}

impl Entry {
    fn is_leftover_at(&self, now: SystemTime) -> bool {
        // An error means that the file is dated in the future.
        now.duration_since(self.stat.modified)
            .is_ok_and(|age| age >= LEFTOVER_AGE)
    }

    fn is_byte_dir(&self) -> bool {
        self.stat.is_dir && names::is_byte(&self.name)
    }

    fn blob_id(&self) -> Option<BlobId> {
        names::blob_id(&self.name).filter(|_| self.stat.is_file)
    }
}

impl FsBlobStore {
    /// `data` is the vault's `/data`.
    #[must_use]
    pub(crate) fn new(data: PathBuf) -> Self {
        Self {
            data,
            disk: Box::new(OsDisk),
        }
    }

    #[cfg(test)]
    pub(crate) fn on(data: PathBuf, disk: impl Disk + 'static) -> Self {
        Self {
            data,
            disk: Box::new(disk),
        }
    }

    /// Removes a temporary file that the caller itself wrote and no longer wants. If that fails, the sweep
    /// takes the file.
    pub(crate) fn drop_tmp(&self, a: AccountUuid, b: BlobId) {
        let tmp = AccountPaths::new(&self.data, a).blob(b).tmp;
        self.disk.remove(&tmp).ok();
    }

    /// Deletes what crashes left behind in one account: committed blobs that nothing refers to, and
    /// temporary files. Both must be at least 1 hour old at `now`, by the time they were last written.
    ///
    /// `drop_unused` gets each committed blob of that age. It asks whether the blob is still in use, deletes it
    /// if not, and says whether it did. If it fails, the sweep stops with that error.
    ///
    /// It must ask and delete inside one database transaction that shuts the writers of this account out.
    ///
    /// The age protects no blob by itself: a blob keeps the time of its last byte when it gets its final
    /// name, and clocks jump. So whoever commits a row that names a blob first checks, inside that write
    /// transaction, that [`get`](BlobStore::get) finds it. Without both, stored mail is lost.
    ///
    /// # Errors
    /// Files deleted before the error stay deleted. The sweep can be repeated.
    pub(crate) fn sweep(
        &self,
        a: AccountUuid,
        now: SystemTime,
        drop_unused: &mut dyn FnMut(BlobId) -> Result<bool, StoreError>,
    ) -> Result<Swept, StoreError> {
        let account = AccountPaths::new(&self.data, a);
        self.require_account(&account)?;
        let mut swept = Swept::default();
        if !self.has_dir(&account.blobs)? {
            return Ok(swept);
        }
        for first in self.entries(&account.blobs)? {
            let first = first?;
            if first.stat.is_dir && first.path == account.tmp {
                self.sweep_temporary(&account, now, &mut swept)?;
                continue;
            }
            if !first.is_byte_dir() {
                swept.unknown += 1;
                continue;
            }
            for second in self.entries(&first.path)? {
                let second = second?;
                if !second.is_byte_dir() {
                    swept.unknown += 1;
                    continue;
                }
                for file in self.entries(&second.path)? {
                    let file = file?;
                    // A blob in the directory of another one is not ours: `delete` would miss it.
                    match file
                        .blob_id()
                        .filter(|b| account.blob(*b).file == file.path)
                    {
                        None => swept.unknown += 1,
                        Some(b) if file.is_leftover_at(now) && drop_unused(b)? => {
                            swept.blobs += 1;
                        }
                        Some(_) => {}
                    }
                }
            }
        }
        Ok(swept)
    }

    /// Whether there is any file with the name of a committed blob, also in the directory of another one.
    /// Temporary files do not count.
    pub(crate) fn holds_a_blob(&self, a: AccountUuid) -> Result<bool, StoreError> {
        let account = AccountPaths::new(&self.data, a);
        self.require_account(&account)?;
        if !self.has_dir(&account.blobs)? {
            return Ok(false);
        }
        for first in self.entries(&account.blobs)? {
            let first = first?;
            if !first.is_byte_dir() {
                continue;
            }
            for second in self.entries(&first.path)? {
                let second = second?;
                if !second.is_byte_dir() {
                    continue;
                }
                for file in self.entries(&second.path)? {
                    if file?.blob_id().is_some() {
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    }

    /// Without a sync: a temporary file that a crash brings back is removed by the next sweep.
    fn sweep_temporary(
        &self,
        account: &AccountPaths,
        now: SystemTime,
        swept: &mut Swept,
    ) -> Result<(), StoreError> {
        for file in self.entries(&account.tmp)? {
            let file = file?;
            if file.blob_id().is_none() {
                swept.unknown += 1;
            } else if file.is_leftover_at(now) && found(self.disk.remove(&file.path))?.is_some() {
                swept.temporary += 1;
            }
        }
        Ok(())
    }

    /// The entries of a directory, one at a time. What is not there, or goes away meanwhile, is left out.
    fn entries(
        &self,
        dir: &Path,
    ) -> Result<impl Iterator<Item = Result<Entry, StoreError>>, StoreError> {
        let names = found(self.disk.list(dir))?.unwrap_or_else(|| Box::new(iter::empty()));
        Ok(names.filter_map(move |name| self.entry(dir, name).transpose()))
    }

    fn entry(&self, dir: &Path, name: io::Result<OsString>) -> Result<Option<Entry>, StoreError> {
        let name = name?;
        let path = dir.join(&name);
        Ok(found(self.disk.stat(&path))?.map(|stat| Entry { name, path, stat }))
    }

    fn require_account(&self, account: &AccountPaths) -> Result<(), StoreError> {
        if self.has_dir(&account.account)? {
            Ok(())
        } else {
            Err(StoreError::NoSuchAccount)
        }
    }

    /// Fails for anything that is not a real directory: a link could lead into another account (INV-11).
    fn has_dir(&self, path: &Path) -> Result<bool, StoreError> {
        match found(self.disk.stat(path))? {
            Some(stat) if !stat.is_dir => Err(StoreError::Disk(ErrorKind::NotADirectory)),
            stat => Ok(stat.is_some()),
        }
    }

    /// Turns "not found" into the thing that is missing: the account, or else the blob.
    fn or_missing<T>(
        &self,
        account: &AccountPaths,
        result: io::Result<T>,
    ) -> Result<T, StoreError> {
        match found(result)? {
            Some(value) => Ok(value),
            None => Err(self
                .require_account(account)
                .err()
                .unwrap_or(StoreError::NoSuchBlob)),
        }
    }

    fn make_dir(&self, account: &AccountPaths, dir: &Path) -> Result<(), StoreError> {
        match self.disk.make_dir(dir) {
            Err(error) if error.kind() == ErrorKind::AlreadyExists => Ok(()),
            result => self.or_missing(account, result),
        }
    }

    fn move_into_place(&self, account: &AccountPaths, blob: &BlobPaths) -> Result<(), StoreError> {
        // A rename replaces a file that is there. No second writer can bring one between the check and the
        // rename: only `commit` makes a final name, all commits of this process wait here for each other,
        // and no other process writes here (B3.1).
        let _renaming = RENAMING.lock().unwrap_or_else(PoisonError::into_inner);
        if found(self.disk.stat(&blob.file))?.is_some() {
            return Err(StoreError::BlobExists);
        }
        self.make_dir(account, &blob.first)?;
        self.make_dir(account, &blob.second)?;
        self.or_missing(account, self.disk.rename(&blob.tmp, &blob.file))
    }
}

impl BlobStore for FsBlobStore {
    fn put_tmp(
        &self,
        a: AccountUuid,
        b: BlobId,
        r: &mut dyn Read,
        budget: &mut Budget,
    ) -> Result<(), StoreError> {
        let account = AccountPaths::new(&self.data, a);
        self.require_account(&account)?;
        self.make_dir(&account, &account.blobs)?;
        self.has_dir(&account.blobs)?;
        self.make_dir(&account, &account.tmp)?;
        let tmp = account.blob(b).tmp;
        let mut file = match self.disk.create(&tmp) {
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                return Err(StoreError::BlobExists);
            }
            result => self.or_missing(&account, result)?,
        };
        // If the removal fails too, the sweep takes the file, and the first error is the one that counts.
        // A failed sync is not tried again: the second could report success for data that is lost.
        fill(&mut *file, r, budget).inspect_err(|_| drop(self.disk.remove(&tmp)))
    }

    fn commit(&self, a: AccountUuid, b: BlobId) -> Result<(), StoreError> {
        let account = AccountPaths::new(&self.data, a);
        let blob = account.blob(b);
        self.move_into_place(&account, &blob)?;
        // The whole way down to the file, also when this call made none of the directories: whoever made
        // them may have died, or may still be running, before the sync.
        // shortcut: 4 syncs for each blob; remember the synced directories if ingest is ever slowed by them.
        for dir in [&blob.second, &blob.first, &account.blobs, &account.account] {
            // The name is ours since the rename, and no row has it: the caller hears that there is no blob. If
            // the removal fails too, the sweep takes the file, and the first error is the one that counts.
            if let Err(error) = self.disk.sync_dir(dir) {
                self.delete(a, b).ok();
                return Err(error.into());
            }
        }
        Ok(())
    }

    fn get(&self, a: AccountUuid, b: BlobId) -> Result<(u64, Box<dyn Read + Send>), StoreError> {
        let account = AccountPaths::new(&self.data, a);
        self.has_dir(&account.blobs)?;
        self.or_missing(&account, self.disk.open(&account.blob(b).file))
    }

    fn delete(&self, a: AccountUuid, b: BlobId) -> Result<(), StoreError> {
        let account = AccountPaths::new(&self.data, a);
        let blob = account.blob(b);
        found(self.disk.remove(&blob.file))?;
        // Also when the file was gone: an earlier call may have stopped before its sync.
        match found(self.disk.sync_dir(&blob.second))? {
            Some(()) => Ok(()),
            None => self.require_account(&account),
        }
    }
}

/// `None` for "not found".
fn found<T>(result: io::Result<T>) -> Result<Option<T>, StoreError> {
    match result {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        result => Ok(Some(result?)),
    }
}

fn fill(file: &mut dyn NewFile, r: &mut dyn Read, budget: &mut Budget) -> Result<(), StoreError> {
    let mut buffer = vec![0; PIECE];
    loop {
        let piece = match r.read(&mut buffer) {
            Ok(0) => return Ok(file.sync()?),
            // `None` if the reader claims more than it was given room for.
            Ok(length) => buffer
                .get(..length)
                .ok_or(StoreError::Reader(ErrorKind::InvalidData))?,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(StoreError::Reader(error.kind())),
        };
        if !budget.charge(piece.len()) {
            return Err(StoreError::OverBudget);
        }
        file.write(piece)?;
    }
}
