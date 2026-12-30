//! *Sweep* (SCR-038, decisions 5 and 6; SCR-061, section 6): deletes the blobs of one account that no row names, and
//! checks the ones that are named.

use std::time::SystemTime;

use rusqlite::{Connection, Transaction, TransactionBehavior};

use super::read::all;
use super::upload::any_expired;
use super::{AccountStore, Step, seconds};
use crate::blobs::{BlobStore, Swept};
use crate::{AccountUuid, BlobId, StoreError};

/// Every result of a sweep. After any but the first, some leftovers may be gone. The sweep can be repeated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sweeping {
    Done {
        /// Files deleted: blobs that no row names, and temporary files.
        deleted: u64,
        /// Files and directories that the store did not name. They were left alone.
        strange: u64,
    },
    /// The sweep is done, and the account is damaged. Nothing was repaired.
    Damaged {
        deleted: u64,
        strange: u64,
        /// Blobs that a row names and that have no file.
        lost: u64,
        /// What is charged is not the sum of what the account holds.
        wrong_charge: bool,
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
    /// Deletes what is left of deliveries and uploads that did not end, if it is at least 1 hour old at `now`.
    pub(crate) fn sweep(&self, a: AccountUuid, now: SystemTime) -> Sweeping {
        self.try_sweep(a, now)
            .and_then(|swept| {
                let (deleted, strange) = (swept.blobs + swept.temporary, swept.unknown);
                Ok(match self.inspect(a)? {
                    (0, false) => Sweeping::Done { deleted, strange },
                    (lost, wrong_charge) => Sweeping::Damaged {
                        deleted,
                        strange,
                        lost,
                        wrong_charge,
                    },
                })
            })
            .unwrap_or_else(Sweeping::from)
    }

    fn try_sweep(&self, a: AccountUuid, now: SystemTime) -> Result<Swept, StoreError> {
        // Nothing is deleted, no temporary file either, in an account that is not settled or not of this version.
        let lease = self.writer(a)?;
        let expired = any_expired(&lease.0, seconds(now))?;
        drop(lease);
        if expired {
            self.drop_expired(a, seconds(now))?;
        }
        let mut drop_unnamed = |blob| self.drop_unnamed(a, blob);
        self.blobs.sweep(a, now, &mut drop_unnamed)
    }

    /// How many blobs are named and lost, and whether the charge is wrong.
    ///
    /// Every sweep holds the id of every named blob in memory and opens every named file. Only the quota of the
    /// account bounds their number.
    fn inspect(&self, a: AccountUuid) -> Result<(u64, bool), StoreError> {
        let lease = self.reader(a)?;
        let sql = "SELECT used_bytes <> (SELECT coalesce(sum(size_bytes), 0) FROM email)
                       + (SELECT coalesce(sum(size), 0) FROM upload)
                       + (SELECT coalesce(sum(size_bytes), 0) FROM submission)
                   FROM quota WHERE id = 1";
        let wrong_charge = lease.0.query_row(sql, [], |row| row.get(0))?;
        // shortcut: 16 bytes in memory for each message; read them in pages if an account outgrows that.
        let sql = "SELECT blob_id FROM email UNION ALL SELECT blob_id FROM upload
                   UNION ALL SELECT blob_id FROM submission WHERE blob_id IS NOT NULL";
        let named = all(&lease.0, sql, [], |row| row.get(0))?;
        drop(lease);
        let mut lost = 0;
        for blob in named.into_iter().map(BlobId) {
            match self.blobs.get(a, blob) {
                Ok(_) => {}
                // Not lost if its row went first, as after a cancel.
                Err(StoreError::NoSuchBlob) => {
                    self.step(Step::Ask, None)?;
                    lost += u64::from(is_named(&self.reader(a)?.0, blob)?);
                }
                Err(why) => return Err(why),
            }
        }
        Ok((lost, wrong_charge))
    }

    /// Asks and deletes in one write transaction. An insert that waits for it looks for its blob afterwards.
    /// It ends before the next blob, so that mail can go in between.
    pub(super) fn drop_unnamed(&self, a: AccountUuid, blob: BlobId) -> Result<bool, StoreError> {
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
        if is_named(conn, blob)? {
            return Ok(false);
        }
        self.step(Step::DropBlob, Some(conn))?;
        self.blobs.delete(a, blob)?;
        Ok(true)
    }
}

fn is_named(conn: &Connection, blob: BlobId) -> Result<bool, StoreError> {
    let sql = "SELECT EXISTS(SELECT 1 FROM email WHERE blob_id = ?1)
                   OR EXISTS(SELECT 1 FROM upload WHERE blob_id = ?1)
                   OR EXISTS(SELECT 1 FROM submission WHERE blob_id = ?1)";
    Ok(conn.query_row(sql, [&blob.0[..]], |row| row.get(0))?)
}
