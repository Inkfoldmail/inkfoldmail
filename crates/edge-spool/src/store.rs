//! The seam to the spool: the calls that the listener makes, so that its tests can let each one fail or hang. It
//! holds no rule. The calls block, on the disk and on each other.

use inkfold_evp::Record;
use inkfold_spool::{Error, Message, RecordWriter, Spool, VspHeader};

/// A call that takes a message or a record gives it back only after a success. A failure has undone the message.
pub trait Store: Send + Sync + 'static {
    type Message;
    type Writer;

    fn message(&self) -> Self::Message;
    fn create(&self, message: Self::Message, header: &VspHeader) -> Result<Self::Writer, Error>;
    fn write(&self, writer: Self::Writer, bytes: &[u8]) -> Result<Self::Writer, Error>;
    fn finish(&self, writer: Self::Writer, edge_sig: &[u8; 64]) -> Result<Self::Message, Error>;
    fn commit(&self, message: Self::Message) -> Result<(), Error>;
    fn has_stopped(&self) -> bool;
}

/// The one implementation outside the tests. The process never opens its spool a second time, so it can be `'static`.
pub struct Files(pub &'static Spool);

impl Store for Files {
    type Message = Message<'static>;
    type Writer = RecordWriter<'static>;

    fn message(&self) -> Self::Message {
        self.0.message()
    }

    fn create(&self, message: Self::Message, header: &VspHeader) -> Result<Self::Writer, Error> {
        message.create(header)
    }

    fn write(&self, writer: Self::Writer, bytes: &[u8]) -> Result<Self::Writer, Error> {
        writer.write(bytes)
    }

    fn finish(&self, writer: Self::Writer, edge_sig: &[u8; 64]) -> Result<Self::Message, Error> {
        writer.finish(edge_sig)
    }

    fn commit(&self, message: Self::Message) -> Result<(), Error> {
        message.commit()
    }

    fn has_stopped(&self) -> bool {
        self.0.used_bytes().is_err()
    }
}

/// The header of the record's file. Only its test finds two lengths that are exchanged here (SCR-051, section 10).
pub fn header(record: &Record<'_>) -> VspHeader {
    VspHeader {
        delivery_id: record.delivery_id,
        account: record.account.0,
        routing: record.routing.to_vec(),
        seal_epoch: record.seal_epoch,
        lens: [
            record.pkesk_len,
            record.envelope_len,
            record.seipd_len,
            record.previews_len,
        ],
    }
}
