//! Records of the format in `format.rs`, on the store in `lib.rs`.

use std::fmt;

use blake3::Hasher;

use crate::format::{Checked, check};
use crate::{Budget, Error, Message, Parts, Spool, Taken, VspHeader, Writer};

impl Spool {
    /// Starts a record. Its name comes from the two ids in the header. Nothing is stored before
    /// [`RecordWriter::commit`] returns.
    ///
    /// The header stands before the parts and holds their lengths and the edge's signature, so the caller has
    /// the whole sealed record before this call.
    ///
    /// # Errors
    ///
    /// [`Error::BadRecord`], before a file is made, if `routing` is longer than 65,418 bytes or `lens` add up
    /// to more than 75,497,472. [`Error::NameTaken`] if a record of these ids is being written or is stored.
    /// [`Error::NoRoom`] if the header would pass the limit or the disk is full.
    pub fn create(&self, header: &VspHeader) -> Result<RecordWriter<'_>, Error> {
        self.message().create(header)
    }
}

impl<'a> Message<'a> {
    /// Starts the next record, as [`Spool::create`] does. A failure ends the message: nothing of it is stored,
    /// and its files are removed.
    ///
    /// # Errors
    ///
    /// As [`Spool::create`]. Also [`Error::BadRecord`] for a record after the hundredth, and [`Error::NoRoom`]
    /// if the parts of all records would add up to more than 512 MiB. Both come before a file is made.
    pub fn create(self, header: &VspHeader) -> Result<RecordWriter<'a>, Error> {
        let bytes = header.encode()?;
        let file = self.create_raw(header.name(), header.parts_len())?;
        let mut hash = Hasher::new();
        hash.update(&bytes);
        Ok(RecordWriter {
            file: file.write(&bytes)?,
            hash,
            left: header.parts_len(),
        })
    }
}

/// A record that is being written. Dropping it before [`RecordWriter::commit`] or [`RecordWriter::finish`]
/// removes what was written, the other records of its message included.
pub struct RecordWriter<'a> {
    file: Writer<'a>,
    hash: Hasher,
    /// The bytes of the parts that are still to come.
    left: u64,
}

impl<'a> RecordWriter<'a> {
    /// Adds the next bytes of the four parts, in file order. A failure ends the record, so the writer comes
    /// back only after a success.
    ///
    /// # Errors
    ///
    /// [`Error::BadRecord`] if this is more than `lens` add up to. [`Error::NoRoom`] if the piece would pass
    /// the limit or the disk is full. If the file cannot be removed after a failure, the caller gets that
    /// error, and the bytes stay counted until the next start empties `tmp`, even if the file is gone. The
    /// limit then errs on the safe side.
    pub fn write(self, bytes: &[u8]) -> Result<Self, Error> {
        let Self {
            file,
            mut hash,
            left,
        } = self;
        let Some(left) = left.checked_sub(bytes.len() as u64) else {
            return Err(file.fail(Error::BadRecord));
        };
        let file = file.write(bytes)?;
        hash.update(bytes);
        Ok(Self { file, hash, left })
    }

    /// Adds the trailer and stores the message, of which this is the last record: only after a success is it
    /// safe to tell the sender so. After an error it is not stored, unless the spool has stopped: then the
    /// message may be there at the next start, with all of its records.
    ///
    /// # Errors
    ///
    /// [`Error::BadRecord`] if parts are missing. Otherwise a step failed, and it is not tried again.
    /// [`Error::NameTaken`] if `ready` has the name: a store never replaces a file.
    pub fn commit(self) -> Result<(), Error> {
        self.finish()?.commit()
    }

    /// Adds the trailer and gives the message back, for its next record or its [`Message::commit`]. The record
    /// is not stored yet.
    ///
    /// # Errors
    ///
    /// [`Error::BadRecord`] if parts are missing. Otherwise a step failed. Either ends the message.
    pub fn finish(self) -> Result<Message<'a>, Error> {
        if self.left > 0 {
            return Err(self.file.fail(Error::BadRecord));
        }
        self.file.write(self.hash.finalize().as_bytes())?.finish()
    }
}

impl Taken<'_> {
    /// Reads the whole file and checks that it is the record of its name, and undamaged. This does not show
    /// who wrote it. Nothing changes on the disk, whatever is found, and the record stays taken.
    ///
    /// The budget is charged for the header and the parts, before each is read. 75,563,007 bytes are enough
    /// for every record that [`Spool::create`] accepts.
    ///
    /// # Errors
    ///
    /// [`Error::Damaged`] and [`Error::UnknownVersion`] refuse the file. [`Error::OverBudget`],
    /// [`Error::Io`] and [`Error::Stopped`] say nothing about it.
    pub fn check(&self, budget: &mut Budget) -> Result<Record<'_>, Error> {
        let checked = check(self.open()?, self.len(), &self.mark.name, budget)?;
        Ok(Record {
            taken: self,
            checked,
        })
    }
}

/// A record that passed [`Taken::check`].
pub struct Record<'a> {
    taken: &'a Taken<'a>,
    checked: Checked,
}

impl Record<'_> {
    /// The header that was checked.
    #[must_use]
    pub fn header(&self) -> &VspHeader {
        self.checked.header()
    }

    /// Opens the file again, to read the parts for sending. The budget is not charged for it.
    ///
    /// # Errors
    ///
    /// The file could not be opened or read, or the spool has stopped.
    pub fn parts(&self) -> Result<Parts<'_>, Error> {
        self.checked.parts(Box::new(self.taken.open()?))
    }
}

/// Without a field, as [`VspHeader`].
impl fmt::Debug for Record<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Record(..)")
    }
}
