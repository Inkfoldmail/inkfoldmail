//! Records of the format in `format.rs`, on the store in `lib.rs`.

use std::fmt;

use blake3::Hasher;

use crate::format::{Checked, check};
use crate::message::MessageWriter;
use crate::{Budget, Error, Message, Parts, Spool, Taken, VspHeader};

#[cfg(test)]
impl Spool {
    /// Starts the only record of a message.
    pub(crate) fn create(&self, header: &VspHeader) -> Result<RecordWriter<'_>, Error> {
        self.message().create(header)
    }
}

impl<'a> Message<'a> {
    /// Starts the next record. Its name comes from the two ids in the header. A failure ends the message:
    /// nothing of it is stored, and its files are removed.
    ///
    /// The header stands before the parts and holds their lengths, so the caller knows these before it seals
    /// the body.
    ///
    /// # Errors
    ///
    /// Before a file is made: [`Error::BadRecord`] if `routing` is longer than 65,418 bytes, if `pkesk` and
    /// `envelope` add up to more than 1,048,576, if `lens` add up to more than 75,497,472, or for a record after
    /// the hundredth, and [`Error::NoRoom`] if the parts of all records would add up to more than 512 MiB.
    /// [`Error::NameTaken`] if a record of these ids is being written or is stored. [`Error::NoRoom`] also if the
    /// header would pass the limit or the disk is full.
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

/// A record that is being written. Dropping it before [`RecordWriter::finish`] removes what was
/// written, the other records of its message included.
pub struct RecordWriter<'a> {
    file: MessageWriter<'a>,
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
    /// error, and the spool has stopped.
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

    /// Adds the edge's signature, which the spool does not check, and the trailer. Gives the message back, for
    /// its next record or its [`Message::commit`]. The record is not stored yet.
    ///
    /// # Errors
    ///
    /// [`Error::BadRecord`] if parts are missing. Otherwise a step failed. Either ends the message.
    pub fn finish(mut self, edge_sig: &[u8; 64]) -> Result<Message<'a>, Error> {
        if self.left > 0 {
            return Err(self.file.fail(Error::BadRecord));
        }
        self.hash.update(edge_sig);
        let file = self.file.write(edge_sig)?;
        file.write(self.hash.finalize().as_bytes())?.finish()
    }

    /// Stores a message that ends with this record.
    #[cfg(test)]
    pub(crate) fn commit(self, edge_sig: &[u8; 64]) -> Result<(), Error> {
        self.finish(edge_sig)?.commit()
    }
}

impl<'a> Taken<'a> {
    /// Reads the whole file and checks that it is the record of its name, and undamaged. This does not show
    /// who wrote it. Nothing changes on the disk, whatever is found, and the record stays taken.
    ///
    /// The budget is charged for the header and the parts, before each is read. 75,563,007 bytes are enough
    /// for every record that [`Message::create`] accepts.
    ///
    /// # Errors
    ///
    /// [`Error::Damaged`] and [`Error::UnknownVersion`] refuse the file. [`Error::OverBudget`],
    /// [`Error::Io`] and [`Error::Stopped`] say nothing about it.
    pub fn check(&self, budget: &mut Budget) -> Result<Record<'a>, Error> {
        let checked = check(self.open()?, self.len(), &self.mark.name, budget)?;
        Ok(Record {
            spool: self.mark.spool,
            checked,
        })
    }
}

/// A record that passed [`Taken::check`]. It borrows the spool and not the [`Taken`], so that both can go from task to
/// task. The caller keeps the `Taken` for as long as it reads: after its end the file may go.
pub struct Record<'a> {
    spool: &'a Spool,
    checked: Checked,
}

impl<'a> Record<'a> {
    /// The header that was checked.
    #[must_use]
    pub fn header(&self) -> &VspHeader {
        self.checked.header()
    }

    /// The edge's signature. Nothing here checks it.
    #[must_use]
    pub fn edge_sig(&self) -> &[u8; 64] {
        self.checked.edge_sig()
    }

    /// Opens the file again, to read the parts for sending. The budget is not charged for it.
    ///
    /// # Errors
    ///
    /// The file could not be opened or read, or the spool has stopped.
    pub fn parts(&self) -> Result<Parts<'a>, Error> {
        let file = self.spool.read(&self.header().name())?;
        self.checked.parts(Box::new(file))
    }
}

/// Without a field, as [`VspHeader`].
impl fmt::Debug for Record<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Record(..)")
    }
}
