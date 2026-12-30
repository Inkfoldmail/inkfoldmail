//! All records of a message are stored, or none (SCR-050).

use crate::fs::{Dir, Entry};
use crate::list::{MAX_RECORDS, encode_list};
use crate::{Error, Failure, ListName, Name, Spool, Unstored, Writer};

/// The most bytes of the parts of all records of a message (B5.1, 512 MiB).
const MAX_SEALED: u64 = 536_870_912;

/// A message that is being stored, with one record for each account. Dropping it before [`Message::commit`]
/// removes what was written.
pub struct Message<'a> {
    pub(crate) spool: &'a Spool,
    /// The finished records: each is whole and synced in `tmp`.
    pub(crate) records: Vec<Unstored<'a>>,
    /// The bytes of the parts of all records.
    pub(crate) sealed: u64,
}

impl Spool {
    /// Starts a message of 1 to 100 records. Nothing is stored before [`Message::commit`] returns.
    #[must_use]
    pub fn message(&self) -> Message<'_> {
        Message {
            spool: self,
            records: Vec::new(),
            sealed: 0,
        }
    }
}

impl<'a> Message<'a> {
    /// Starts a record of any bytes, which counts `sealed` towards the cap on a message.
    pub(crate) fn create_raw(
        mut self,
        name: Name,
        sealed: u64,
    ) -> Result<MessageWriter<'a>, Error> {
        if self.records.len() == MAX_RECORDS {
            return Err(Error::BadRecord);
        }
        let sum = self.sealed.checked_add(sealed);
        self.sealed = sum.filter(|sum| *sum <= MAX_SEALED).ok_or(Error::NoRoom)?;
        Ok(MessageWriter {
            file: self.spool.create_raw(name)?,
            message: self,
        })
    }

    /// Stores all records: only after a success is it safe to tell the sender so. After an error nothing is
    /// stored, unless the spool has stopped: then the next start finds all of them or none.
    ///
    /// # Errors
    ///
    /// [`Error::BadRecord`] for a message without a record. Otherwise a step failed, and it is not tried again.
    /// [`Error::NameTaken`] if `ready` has one of the names: a store never replaces a file.
    pub fn commit(mut self) -> Result<(), Error> {
        match self.records.len() {
            0 | 1 => {
                let record = self.records.pop();
                record.map_or(Err(Error::BadRecord), commit_one)
            }
            _ => self.commit_all(),
        }
    }

    fn commit_all(self) -> Result<(), Error> {
        let Self {
            spool, mut records, ..
        } = self;
        let list = ListName::of(records[0].name.clone());
        let bytes = encode_list(records.iter().map(|record| &record.name));
        let len = bytes.len() as u64;
        spool.running()?;
        spool.charge(len)?;
        let written = spool
            .fs
            .create(Dir::Tmp, list.as_str())
            .and_then(|mut file| {
                file.write(&bytes)?;
                file.sync()
            });
        if let Err(error) = written {
            return Err(undo(&mut records, 0, &list, len, error.into()));
        }
        // Without it a part of the message could be in `ready` with no list.
        spool.sync_dir(Dir::Tmp)?;

        // Held to the end, so that nobody takes or lists a record of a message that is not stored whole.
        let _taken = spool.taken()?;
        for at in 0..records.len() {
            if let Err(error) = spool.must_be_free(Dir::Ready, &records[at].name) {
                return Err(undo(&mut records, 0, &list, len, error));
            }
        }
        for at in 0..records.len() {
            if let Err(error) = records[at].publish() {
                if records[at].done {
                    return Err(error);
                }
                return Err(undo(&mut records, at, &list, len, error));
            }
        }
        spool.sync_dir(Dir::Ready)?;
        if let Err(error) = spool.fs.remove(Dir::Tmp, list.as_str()) {
            spool.stop();
            return Err(error.into());
        }
        // Until this returns a power cut can bring the list back, and the next start would then delete the
        // records.
        spool.sync_dir(Dir::Tmp)?;
        spool.release(len);
        Ok(())
    }
}

/// A record of a message that is being written. Dropping it, or a failure, ends the message.
pub(crate) struct MessageWriter<'a> {
    file: Writer<'a>,
    message: Message<'a>,
}

impl<'a> MessageWriter<'a> {
    pub(crate) fn write(self, bytes: &[u8]) -> Result<Self, Error> {
        let Self { file, message } = self;
        match file.add(bytes) {
            Ok(file) => Ok(Self { file, message }),
            Err(failure) => Err(refuse(message.spool, failure)),
        }
    }

    pub(crate) fn finish(self) -> Result<Message<'a>, Error> {
        let Self { file, mut message } = self;
        match file.finish() {
            Ok(entry) => {
                message.records.push(entry);
                Ok(message)
            }
            Err(failure) => Err(refuse(message.spool, failure)),
        }
    }

    pub(crate) fn fail(self, cause: Error) -> Error {
        refuse(self.message.spool, self.file.fail(cause))
    }
}

/// What the caller of a message gets. A file of it that could not be removed stops the spool.
fn refuse(spool: &Spool, failure: Failure) -> Error {
    if failure.left {
        spool.stop();
    }
    failure.error
}

/// The write order of B5.3 for a message with one record. It needs no list.
pub(crate) fn commit_one(mut entry: Unstored<'_>) -> Result<(), Error> {
    let spool = entry.spool;
    let _taken = spool.taken()?;
    // Nothing is renamed yet: dropping `entry` removes the file, or stops the spool.
    spool.must_be_free(Dir::Ready, &entry.name)?;
    if let Err(error) = entry.publish() {
        if entry.done {
            return Err(error);
        }
        return Err(refuse(spool, entry.fail(error)));
    }
    spool.sync_dir(Dir::Ready)?;
    // Until this returns a power cut can bring the name in `tmp` back, and the next start would remove it. Where
    // two names are a file with one link, that frees the stored record (SCR-090).
    spool.sync_dir(Dir::Tmp)
}

/// Undoes a store whose list may be there and whose first `renamed` records are in `ready`. Returns what the
/// caller of the store has to know: `cause`, or that a step failed here too, and then the spool has stopped.
///
/// The order binds, and from the look before the renames on the caller holds the lock. Otherwise the list
/// could name a record that another store has made since, and a start would delete it.
fn undo(
    records: &mut [Unstored<'_>],
    renamed: usize,
    list: &ListName,
    list_len: u64,
    cause: Error,
) -> Error {
    let spool = records[0].spool;
    let (in_ready, in_tmp) = records.split_at_mut(renamed);
    let result = (|| {
        spool.running()?;
        for record in &*in_ready {
            spool.fs.remove(Dir::Ready, record.name.as_str())?;
        }
        if !in_ready.is_empty() {
            spool.sync_dir(Dir::Ready)?;
        }
        // A creation can report an error although it was done.
        if let Some(Entry::File(_)) = spool.fs.stat(Dir::Tmp, list.as_str().as_ref())? {
            spool.fs.remove(Dir::Tmp, list.as_str())?;
        }
        // Or the list could come back after its names were used again.
        spool.sync_dir(Dir::Tmp)?;
        spool.release(list_len + in_ready.iter().map(|record| record.len).sum::<u64>());
        // Last: until here the names are in use.
        in_tmp.iter_mut().try_for_each(Unstored::remove)
    })();
    match result {
        Ok(()) => cause,
        Err(error) => {
            spool.stop();
            error
        }
    }
}
