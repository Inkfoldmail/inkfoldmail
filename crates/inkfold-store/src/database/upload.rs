//! What a member uploads: the file, its row and its charge (SCR-061, section 6).

use std::io::Read;

use rusqlite::{Connection, params};

use super::limit::{give_back, update_quota};
use super::{AccountStore, Step, Unwritten};
use crate::blobs::BlobStore;
use crate::{AccountUuid, BlobId, Budget, StoreError};

impl AccountStore {
    /// The file first, then the row and the charge in one transaction, as for a delivery.
    pub(crate) fn add_upload(
        &self,
        a: AccountUuid,
        blob: BlobId,
        body: &mut dyn Read,
        budget: &mut Budget,
        expires: i64,
    ) -> Result<i64, StoreError> {
        let before = budget.remaining();
        self.write_blob(a, blob, body, budget)?;
        let size = before.saturating_sub(budget.remaining());
        let size = i64::try_from(size).unwrap_or(i64::MAX);
        self.write(a, |conn| {
            self.step(Step::Upload, Some(conn))?;
            let sql = "INSERT INTO upload(blob_id, size, expires) VALUES(?1, ?2, ?3)";
            conn.execute(sql, params![&blob.0[..], size, expires])?;
            self.step(Step::Charge, Some(conn))?;
            let sql = "UPDATE quota SET used_bytes = used_bytes + ?1 WHERE id = 1";
            if !update_quota(conn, sql, size)? {
                return Err(StoreError::OverQuota);
            }
            self.step(Step::FindBlob, Some(conn))?;
            // Last: a sweep may have taken the blob while this call waited for the writer.
            self.blobs.get(a, blob)?;
            Ok(Some(()))
        })
        .map_err(|Unwritten { why, undone }| {
            if undone {
                self.drop_blob(a, blob);
            }
            why
        })?;
        Ok(size)
    }

    /// Takes the uploads away that have expired at `now`, with their charge. Their files are then leftovers.
    pub(super) fn drop_expired(&self, a: AccountUuid, now: i64) -> Result<(), StoreError> {
        self.write(a, |conn| {
            self.step(Step::Upload, Some(conn))?;
            let sql = "SELECT coalesce(sum(size), 0) FROM upload WHERE expires <= ?1";
            let size = conn.query_row(sql, [now], |row| row.get(0))?;
            conn.execute("DELETE FROM upload WHERE expires <= ?1", [now])?;
            self.step(Step::Charge, Some(conn))?;
            give_back(conn, size)?;
            Ok(Some(()))
        })
        .map_err(|unwritten| unwritten.why)?;
        Ok(())
    }
}

/// Whether [`AccountStore::drop_expired`] has something to do.
pub(super) fn any_expired(conn: &Connection, now: i64) -> Result<bool, StoreError> {
    let sql = "SELECT EXISTS(SELECT 1 FROM upload WHERE expires <= ?1)";
    Ok(conn.query_row(sql, [now], |row| row.get(0))?)
}
