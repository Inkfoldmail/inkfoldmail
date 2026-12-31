//! A message's blob, by the blob's id (SCR-060, decision 1).

use std::io::{ErrorKind, Read};

use rusqlite::OptionalExtension;

use super::AccountStore;
use crate::blobs::BlobStore;
use crate::{AccountUuid, BlobId, StoreError};

impl AccountStore {
    pub(crate) fn blob(
        &self,
        a: AccountUuid,
        id: BlobId,
    ) -> Result<(u64, Box<dyn Read + Send>), StoreError> {
        let lease = self.reader(a)?;
        // `upload` and `submission` are not asked: what only they name is no blob of a message.
        let sql = "SELECT 1 FROM email WHERE blob_id = ?1";
        let found = lease.0.query_row(sql, [&id.0[..]], |_| Ok(()));
        let found = found.optional()?;
        drop(lease);
        found.ok_or(StoreError::NoSuchBlob)?;
        self.blobs.get(a, id).map_err(|why| match why {
            // A row names it, so the file is lost. A client told of no such blob takes the message for gone.
            StoreError::NoSuchBlob => StoreError::Disk(ErrorKind::NotFound),
            why => why,
        })
    }
}
