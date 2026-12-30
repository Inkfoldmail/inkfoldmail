//! Taking a message: the eight steps of SCR-097, section 3.

use blake3::Hasher;

use super::fs::{Dir, Entry, Writable};
use super::journal::{HEAD, Journal, MAX_PARCEL};
use super::{
    ENTRIES_EACH, Error, FileName, Head, Id, Kind, Parcel, Record, State, Store, Submission,
    write_new,
};

/// What is known before the body.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Submit {
    pub id: Id,
    pub key_id: [u8; 32],
    /// The bytes of the sealed message.
    pub size: u32,
}

impl Store {
    /// Starts the body of a submission. One at a time.
    ///
    /// # Errors
    ///
    /// [`Error::Known`]: ask [`Store::answer`] first. [`Error::Busy`] while another body is not done.
    /// [`Error::BadSubmission`] for a size of 0 or above [`MAX_PARCEL`]. [`Error::NoRoom`] at a limit or on a full
    /// disk. Nothing of it stays on the disk.
    pub fn begin(&self, submit: &Submit) -> Result<ParcelWriter<'_>, Error> {
        let mut state = self.running()?;
        if state.submissions.contains_key(&submit.id) {
            return Err(Error::Known);
        }
        if state.taking {
            return Err(Error::Busy);
        }
        if !(1..=MAX_PARCEL).contains(&submit.size) {
            return Err(Error::BadSubmission);
        }
        self.must_have_room(&state, submit)?;
        let number = state.highest.checked_add(1).ok_or(Error::NoRoom)?;
        let name = FileName {
            number,
            id: submit.id,
        };
        state.taking = true;
        drop(state);
        // From here on `entry` ends the body, whatever happens.
        let entry = Body {
            store: self,
            submit: *submit,
            name,
            in_tmp: true,
        };
        Ok(ParcelWriter {
            file: self.fs.create(Dir::Tmp, &name.file(Kind::Parcel))?,
            entry,
            hash: Hasher::new(),
            left: submit.size,
        })
    }

    fn must_have_room(&self, state: &State, submit: &Submit) -> Result<(), Error> {
        let limits = &self.limits;
        let size = u64::from(submit.size);
        let (mut parcels, mut own_parcels) = (size, size);
        let (mut journals, mut own_waiting, mut entries) =
            (HEAD as u64, 1, state.foreign + ENTRIES_EACH);
        // shortcut: a walk over every submission, once for each body. Keep sums if a store of 84,000 is too slow.
        for (id, submission) in &state.submissions {
            let parcel = submission.parcel.unwrap_or(0);
            parcels += parcel;
            journals += submission.journal_len();
            entries += ENTRIES_EACH;
            if id.account == submit.id.account {
                own_parcels += parcel;
                own_waiting += u64::from(!submission.out_done());
            }
        }
        if parcels > limits.parcel_bytes
            || own_parcels > limits.account_parcel_bytes
            || own_waiting > limits.account_journals
            || journals > limits.journal_bytes
            || entries > limits.entries
        {
            return Err(Error::NoRoom);
        }
        Ok(())
    }

    /// Renames a file from `tmp` into `ready`, where its name is new. After an error it is still in `tmp`, or the
    /// store has stopped.
    fn publish(&self, file: &str) -> Result<(), Error> {
        if self.fs.stat(Dir::Ready, file.as_ref())?.is_some() {
            // The store does not know it, so it does not know its disk.
            self.stop();
            return Err(Error::Stopped);
        }
        if let Err(error) = self.fs.rename(file, Dir::Ready) {
            // A rename can report an error although it was done. Only a name that is surely absent says no.
            if !matches!(self.fs.stat(Dir::Ready, file.as_ref()), Ok(None)) {
                self.stop();
            }
            return Err(error.into());
        }
        Ok(())
    }

    /// `ready` first, as SCR-090. Until `tmp` is synced too, a start takes the file back.
    fn sync_both(&self) -> Result<(), Error> {
        self.or_stop(self.fs.sync_dir(Dir::Ready))?;
        self.or_stop(self.fs.sync_dir(Dir::Tmp))
    }

    fn remove_from_tmp(&self, file: &str) -> std::io::Result<()> {
        match self.fs.stat(Dir::Tmp, file.as_ref())? {
            Some(Entry::File(_)) => self.fs.remove(Dir::Tmp, file),
            _ => Ok(()),
        }
    }
}

/// The one body that is being taken. Its end lets the next one begin, and removes what is still in `tmp`.
struct Body<'a> {
    store: &'a Store,
    submit: Submit,
    name: FileName,
    in_tmp: bool,
}

impl Drop for Body<'_> {
    fn drop(&mut self) {
        // What a stopped store left is for the next start.
        if let Ok(mut state) = self.store.running() {
            state.taking = false;
            let file = self.name.file(Kind::Parcel);
            if self.in_tmp && self.store.remove_from_tmp(&file).is_err() {
                self.store.stop();
            }
        }
    }
}

/// A sealed message that is being written. Dropping it removes what was written.
pub struct ParcelWriter<'a> {
    // Declared first, so that it is closed before its file is removed.
    file: Box<dyn Writable>,
    entry: Body<'a>,
    hash: Hasher,
    left: u32,
}

impl<'a> ParcelWriter<'a> {
    /// Adds the next bytes. A failure ends the body, so the writer comes back only after a success.
    ///
    /// # Errors
    ///
    /// [`Error::BadSubmission`] if this is more than the size. Otherwise the disk failed or is full. If the file could
    /// not be removed after that, the store has stopped.
    pub fn write(mut self, bytes: &[u8]) -> Result<Self, Error> {
        self.entry.store.must_run()?;
        let len = u32::try_from(bytes.len()).ok();
        self.left = len
            .and_then(|len| self.left.checked_sub(len))
            .ok_or(Error::BadSubmission)?;
        self.file.write(bytes)?;
        self.hash.update(bytes);
        Ok(self)
    }

    /// Ends the body and syncs it. It is not accepted yet.
    ///
    /// # Errors
    ///
    /// [`Error::BadSubmission`] if bytes are missing. Otherwise as [`ParcelWriter::write`].
    pub fn finish(mut self) -> Result<Unaccepted<'a>, Error> {
        self.entry.store.must_run()?;
        if self.left > 0 {
            return Err(Error::BadSubmission);
        }
        self.file.sync()?;
        Ok(Unaccepted {
            entry: self.entry,
            hash: *self.hash.finalize().as_bytes(),
        })
    }
}

/// A whole sealed message, for the checks that need all of it. Dropping it removes it, and leaves no trace.
pub struct Unaccepted<'a> {
    entry: Body<'a>,
    hash: [u8; 32],
}

impl Unaccepted<'_> {
    /// Reads the bytes back from the disk.
    ///
    /// # Errors
    ///
    /// As [`Store::parcel`].
    pub fn parcel(&self) -> Result<Parcel<'_>, Error> {
        let Body {
            store,
            submit,
            name,
            ..
        } = &self.entry;
        store.must_run()?;
        store.open_parcel(Dir::Tmp, name, submit.size, self.hash)
    }

    /// Accepts the message and gives its number. The times are in seconds since 1970 UTC. Only after this returned may
    /// `Accepted` be said or an attempt begin.
    ///
    /// # Errors
    ///
    /// [`Error::BadSubmission`] unless there are 1 to 100 recipients and the key ends no earlier than `accepted`.
    /// Otherwise a step failed. The message is not accepted; if the store has stopped, the next start may find that it
    /// was, and says so when it is asked.
    pub fn commit(self, recipients: u8, key_ends: u64, accepted: u64) -> Result<u64, Error> {
        let Self {
            entry: mut body,
            hash,
        } = self;
        let Body {
            store,
            submit,
            name,
            ..
        } = body;
        let head = Head {
            name,
            key_id: submit.key_id,
            size: submit.size,
            accepted,
            key_ends,
            recipients,
            parcel: hash,
        };
        let bytes = head.encode();
        let journal = Journal::new(head).ok_or(Error::BadSubmission)?;
        // Declared after `body`, so that the lock is free again when `body` ends.
        let mut state = store.running()?;
        let (parcel_file, journal_file) = (name.file(Kind::Parcel), name.file(Kind::Journal));

        store.publish(&parcel_file)?;
        body.in_tmp = false;
        store.sync_both()?;

        let written = write_new(&*store.fs, &journal_file, &bytes);
        let published = written
            .map_err(Error::from)
            .and_then(|()| store.publish(&journal_file));
        if let Err(error) = published {
            // The number was never given out and is used again.
            if store.must_run().is_ok() {
                store.or_stop(store.remove_from_tmp(&journal_file))?;
                store.or_stop(store.fs.remove(Dir::Ready, &parcel_file))?;
                store.or_stop(store.fs.sync_dir(Dir::Ready))?;
            }
            return Err(error);
        }
        store.sync_both()?;

        state.highest = name.number;
        state.submissions.insert(
            name.id,
            Submission {
                number: name.number,
                parcel: Some(submit.size.into()),
                record: Record::Journal {
                    journal: Box::new(journal),
                    synced: true,
                },
            },
        );
        Ok(name.number)
    }
}
