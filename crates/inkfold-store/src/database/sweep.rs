//! *Sweep* (SCR-038, decisions 5 and 6): deletes the blobs of one account that no row names.

use std::time::SystemTime;

use rusqlite::{Connection, Transaction, TransactionBehavior};

use super::{AccountStore, Step};
use crate::blobs::{BlobStore, Swept};
use crate::{AccountUuid, BlobId, StoreError};

/// Every result of a sweep. After any but the first, some leftovers may be gone. The sweep can be repeated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Sweeping {
    Done {
        /// Files deleted: blobs that no row names, and temporary files.
        deleted: u64,
        /// Files and directories that the store did not name. They were left alone.
        strange: u64,
    },
    NotMigrated,
    NoSuchAccount,
    Busy,
    Failed,
}

impl From<StoreError> for Sweeping {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::NotMigrated => Self::NotMigrated,
            StoreError::NoSuchAccount => Self::NoSuchAccount,
            StoreError::Busy => Self::Busy,
            _ => Self::Failed,
        }
    }
}

impl AccountStore {
    /// Deletes what is left of deliveries that did not end, if it is at least 1 hour old at `now`.
    pub(crate) fn sweep(&self, a: AccountUuid, now: SystemTime) -> Sweeping {
        match self.try_sweep(a, now) {
            Ok(swept) => Sweeping::Done {
                deleted: swept.blobs + swept.temporary,
                strange: swept.unknown,
            },
            Err(error) => error.into(),
        }
    }

    fn try_sweep(&self, a: AccountUuid, now: SystemTime) -> Result<Swept, StoreError> {
        // Nothing is deleted, no temporary file either, in an account that is not settled or not of this version.
        drop(self.writer(a)?);
        let mut drop_unnamed = |blob| self.drop_unnamed(a, blob);
        self.blobs.sweep(a, now, &mut drop_unnamed)
    }

    /// Asks and deletes in one write transaction. An insert that waits for it looks for its blob afterwards.
    /// It ends before the next blob, so that mail can go in between.
    fn drop_unnamed(&self, a: AccountUuid, blob: BlobId) -> Result<bool, StoreError> {
        self.step(Step::Ask, None)?;
        // Settles the account again if a commit has failed since the last blob.
        let lease = self.writer(a)?;
        self.step(Step::Begin, Some(&lease.0))?;
        let transaction = Transaction::new_unchecked(&lease.0, TransactionBehavior::Immediate)?;
        let dropped = self.drop_unnamed_in(&transaction, a, blob);
        let ended = self.roll_back(a, transaction);
        dropped.and_then(|dropped| ended.map(|()| dropped))
    }

    fn drop_unnamed_in(
        &self,
        conn: &Connection,
        a: AccountUuid,
        blob: BlobId,
    ) -> Result<bool, StoreError> {
        self.step(Step::Begun, Some(conn))?;
        let sql = "SELECT EXISTS(SELECT 1 FROM email WHERE blob_id = ?1)";
        if conn.query_row(sql, [&blob.0[..]], |row| row.get(0))? {
            return Ok(false);
        }
        self.step(Step::DropBlob, Some(conn))?;
        self.blobs.delete(a, blob)?;
        Ok(true)
    }
}
