//! What a member uploads: the file, its row and its charge (SCR-061, section 6).

use std::cell::Cell;
use std::io::Read;

use rusqlite::{Connection, Transaction, ffi, params};

use super::limit::{give_back, update_quota};
use super::read::ItemType;
use super::set::SetDone;
use super::{AccountStore, Step};
use crate::blobs::BlobStore;
use crate::{AccountUuid, BlobId, Budget, StoreError};

/// Uploads and submissions have no state of their own (SCR-061, 1.5). [`AccountStore::set`] wants a type all the same;
/// without `if_in_state` it only reads the state of that type, which nobody gets.
pub(super) const NO_TYPE: ItemType = ItemType::EncryptedEmail;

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
        let mut begun = false;
        let row = |conn: &mut Transaction<'_>, _: &mut SetDone<()>| {
            begun = true;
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
            Ok(())
        };
        let added = self.set(a, NO_TYPE, None, row, |_| Some(size));
        match added {
            Ok(_) | Err(StoreError::CommitFailed) => {}
            Err(_) if !begun => self.drop_blob(a, blob),
            // The rollback may have failed, and nobody says so. This settles the account first, and asks for the row.
            // If it fails, the sweep takes the file.
            Err(_) => drop(self.drop_unnamed(a, blob)),
        }
        added.map(|_| size)
    }

    /// Takes the uploads away that have expired at `now`, with their charge. Their files are then leftovers.
    /// If the account is charged for less than they hold, they all stay, and the sweep tells of the wrong charge.
    pub(super) fn drop_expired(&self, a: AccountUuid, now: i64) -> Result<(), StoreError> {
        let charged = Cell::new(true);
        let rows = |conn: &mut Transaction<'_>, _: &mut SetDone<()>| {
            self.step(Step::Upload, Some(conn))?;
            let sql = "SELECT coalesce(sum(size), 0) FROM upload WHERE expires <= ?1";
            let size = conn.query_row(sql, [now], |row| row.get(0))?;
            conn.execute("DELETE FROM upload WHERE expires <= ?1", [now])?;
            self.step(Step::Charge, Some(conn))?;
            match give_back(conn, size) {
                Err(StoreError::Database(ffi::SQLITE_CONSTRAINT_CHECK)) => charged.set(false),
                given => given?,
            }
            Ok(())
        };
        // `None` rolls back.
        self.set(a, NO_TYPE, None, rows, |_| charged.get().then_some(()))?;
        Ok(())
    }
}

/// Whether [`AccountStore::drop_expired`] has something to do.
pub(super) fn any_expired(conn: &Connection, now: i64) -> Result<bool, StoreError> {
    let sql = "SELECT EXISTS(SELECT 1 FROM upload WHERE expires <= ?1)";
    Ok(conn.query_row(sql, [now], |row| row.get(0))?)
}
