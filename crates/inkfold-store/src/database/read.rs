//! What a user reads of the own account. Each call takes a connection of its own and gives it back.

use std::io::Read;
use std::num::NonZeroUsize;

use rusqlite::{
    Connection, OptionalExtension, Params, Row, Statement, Transaction, TransactionBehavior,
};

use super::{AccountStore, Lease, Step};
use crate::blobs::BlobStore;
use crate::{AccountUuid, BlobId, StoreError};

/// What a change log is kept for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ItemType {
    Mailbox,
    EncryptedEmail,
}

impl ItemType {
    /// The value of `state.type` and `changelog.type` (SCR-038, decision 1).
    pub(super) const fn number(self) -> i64 {
        match self {
            Self::Mailbox => 1,
            Self::EncryptedEmail => 2,
        }
    }
}

/// One row of the change log.
// No `Debug` here and below: what an account holds must not reach a log (INV-7).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Change {
    pub change_id: i64,
    pub item_id: i64,
    /// 1 created, 2 updated, 3 destroyed.
    pub op: i64,
}

/// The log above a client's state, and the state of the account, all read in one transaction.
pub struct Changes {
    /// By `change_id`. Up to one more than was asked for: that one only tells that there is more.
    pub rows: Vec<Change>,
    pub last_change: i64,
    /// The lowest state that can still be answered.
    pub min_retained: i64,
}

/// What is stored of a message beside its body.
pub struct Message {
    pub pkesk: Option<Vec<u8>>,
    pub envelope: Vec<u8>,
    pub routing: Vec<u8>,
    pub edge_sig: Vec<u8>,
    pub seal_epoch: u32,
    /// Whole hours since 1970.
    pub received_hour: u32,
    pub size_bucket: u8,
    /// What the quota is charged.
    pub size_bytes: i64,
    pub mailboxes: Vec<i64>,
}

/// Bytes of the quota.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Usage {
    pub used: i64,
    pub limit: i64,
}

impl AccountStore {
    /// The query of SCR-038, decision 3.
    pub(crate) fn changes(
        &self,
        a: AccountUuid,
        of: ItemType,
        since: i64,
        max: NonZeroUsize,
    ) -> Result<Changes, StoreError> {
        let lease = self.reader(a)?;
        let transaction = begin(&lease)?;
        let sql = "SELECT last_change, min_retained FROM state WHERE type = ?1";
        let (last_change, min_retained) =
            transaction.query_row(sql, [of.number()], |row| Ok((row.get(0)?, row.get(1)?)))?;
        if since > last_change || since < min_retained {
            return Err(StoreError::CannotCalculateChanges);
        }
        self.step(Step::Ask, Some(&transaction))?;
        let most = i64::try_from(max.get())
            .unwrap_or(i64::MAX)
            .saturating_add(1);
        let sql = "SELECT change_id, item_id, op FROM changelog WHERE type = ?1 AND change_id > ?2
                   ORDER BY change_id, item_id LIMIT ?3";
        let rows = all(&transaction, sql, [of.number(), since, most], |row| {
            Ok(Change {
                change_id: row.get(0)?,
                item_id: row.get(1)?,
                op: row.get(2)?,
            })
        })?;
        transaction.finish()?;
        Ok(Changes {
            rows,
            last_change,
            min_retained,
        })
    }

    pub(crate) fn message(&self, a: AccountUuid, id: i64) -> Result<Message, StoreError> {
        let lease = self.reader(a)?;
        let transaction = begin(&lease)?;
        let mailboxes = all(&transaction, MAILBOXES, [id], |row| row.get(0))?;
        let sql = "SELECT pkesk, envelope, routing, edge_sig, seal_epoch, received_hour, size_bucket, size_bytes
                   FROM email WHERE id = ?1";
        let found = transaction.query_row(sql, [id], stored).optional()?;
        let message = found.ok_or(StoreError::NoSuchMessage)?;
        transaction.finish()?;
        Ok(Message {
            mailboxes,
            ..message
        })
    }

    pub(crate) fn body(&self, a: AccountUuid, id: i64) -> Result<Box<dyn Read>, StoreError> {
        let lease = self.reader(a)?;
        let sql = "SELECT blob_id FROM email WHERE id = ?1";
        let blob = lease.0.query_row(sql, [id], |row| row.get(0)).optional()?;
        drop(lease);
        let blob = BlobId(blob.ok_or(StoreError::NoSuchMessage)?);
        Ok(self.blobs.get(a, blob)?.1)
    }

    pub(crate) fn usage(&self, a: AccountUuid) -> Result<Usage, StoreError> {
        let lease = self.reader(a)?;
        let sql = "SELECT used_bytes, limit_bytes FROM quota WHERE id = 1";
        Ok(lease.0.query_row(sql, [], |row| {
            Ok(Usage {
                used: row.get(0)?,
                limit: row.get(1)?,
            })
        })?)
    }
}

/// The mailboxes of a message.
pub(super) const MAILBOXES: &str =
    "SELECT mailbox_id FROM email_mailbox WHERE email_id = ?1 ORDER BY mailbox_id";

/// The first eight columns of a row, in the order of the fields. The mailboxes are not in it.
pub(super) fn stored(row: &Row<'_>) -> rusqlite::Result<Message> {
    Ok(Message {
        pkesk: row.get(0)?,
        envelope: row.get(1)?,
        routing: row.get(2)?,
        edge_sig: row.get(3)?,
        seal_epoch: row.get(4)?,
        received_hour: row.get(5)?,
        size_bucket: row.get(6)?,
        size_bytes: row.get(7)?,
        mailboxes: Vec::new(),
    })
}

/// So that several statements see one state of the account. Dropped, it ends too.
pub(super) fn begin<'a>(lease: &'a Lease<'_>) -> Result<Transaction<'a>, StoreError> {
    let begun = Transaction::new_unchecked(&lease.0, TransactionBehavior::Deferred);
    Ok(begun?)
}

pub(super) fn all<T>(
    conn: &Connection,
    sql: &str,
    values: impl Params,
    read: impl FnMut(&Row<'_>) -> rusqlite::Result<T>,
) -> Result<Vec<T>, StoreError> {
    rows(&mut conn.prepare(sql)?, values, read)
}

pub(super) fn rows<T>(
    statement: &mut Statement<'_>,
    values: impl Params,
    read: impl FnMut(&Row<'_>) -> rusqlite::Result<T>,
) -> Result<Vec<T>, StoreError> {
    let rows = statement.query_map(values, read)?;
    Ok(rows.collect::<Result<_, _>>()?)
}
