//! *Insert a delivery*: steps 1 to 3 of the commit protocol (B5.5; SCR-038, decision 5).

use std::io::{self, ErrorKind, Read};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, ffi, params};

use super::{AccountStore, Step};
use crate::blobs::BlobStore;
use crate::{AccountUuid, BlobId, Budget, StoreError};

/// The two mailboxes that mail from the edge goes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role {
    Inbox,
    Junk,
}

impl Role {
    /// The value of `mailbox.role` (SCR-038, decision 9).
    const fn name(self) -> &'static str {
        match self {
            Self::Inbox => "inbox",
            Self::Junk => "junk",
        }
    }
}

/// One message from the edge. Without `Debug`, because everything in it is somebody's mail (INV-7).
pub(crate) struct Delivery<'a> {
    /// The delivery id, by which a repeat is known.
    pub(crate) id: [u8; 16],
    /// Stored as it came; the store does not decode it.
    pub(crate) routing: &'a [u8],
    pub(crate) pkesk: &'a [u8],
    pub(crate) envelope: &'a [u8],
    pub(crate) edge_sig: [u8; 64],
    pub(crate) seal_epoch: u32,
    /// Whole hours since 1970.
    pub(crate) received_hour: u32,
    pub(crate) size_bucket: u8,
    pub(crate) mailbox: Role,
    /// The announced length of `body`. A body of another length is not stored.
    pub(crate) body_length: u64,
    pub(crate) body: &'a mut dyn Read,
    /// For the body, `pkesk`, `envelope` and `routing` together (INV-5).
    pub(crate) budget: &'a mut Budget,
    pub(crate) now: SystemTime,
}

/// Every result of an insert, in the order of SCR-038, decision 5. Only the first two may be acknowledged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Inserted {
    /// The message, its row, its log entry, its charge and its delivery id are on the disk.
    Committed,
    /// The delivery id is on the disk from an earlier delivery. Nothing was stored.
    StoredAlready,
    NoSpace,
    NotMigrated,
    OverQuota,
    NoMailbox,
    NoSuchAccount,
    /// No connection, or no lock on the database, in time.
    Busy,
    OverBudget,
    /// The body's reader failed, or the body has not the announced length.
    BodyFailed,
    /// The file of the blob went away before the commit.
    BlobGone,
    /// It is not known whether the commit took effect. The same delivery can be sent again.
    CommitFailed,
    Failed,
}

impl From<StoreError> for Inserted {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::NoSpace => Self::NoSpace,
            StoreError::NotMigrated => Self::NotMigrated,
            StoreError::NoSuchAccount => Self::NoSuchAccount,
            StoreError::Busy => Self::Busy,
            StoreError::OverBudget => Self::OverBudget,
            StoreError::Reader(_) => Self::BodyFailed,
            StoreError::NoSuchBlob => Self::BlobGone,
            _ => Self::Failed,
        }
    }
}

impl From<rusqlite::Error> for Inserted {
    fn from(error: rusqlite::Error) -> Self {
        StoreError::from(error).into()
    }
}

/// How the transaction ended when it was not committed.
enum Ended {
    /// No row can name the blob.
    RolledBack(Inserted),
    /// A row may name the blob, now or after a crash.
    Unknown(Inserted),
}

impl AccountStore {
    /// Stores a delivery once. `random` gives the 16 random bytes that name the blob, or `None` if it has none.
    pub(crate) fn insert(
        &self,
        a: AccountUuid,
        delivery: Delivery<'_>,
        random: &dyn Fn() -> Option<[u8; 16]>,
    ) -> Inserted {
        match self.try_insert(a, delivery, random) {
            Ok(()) => Inserted::Committed,
            // A commit or a rollback failed since the id was looked up: its row may not be on the disk.
            Err(Inserted::StoredAlready) if !self.is_settled(a) => Inserted::Failed,
            Err(why) => why,
        }
    }

    fn try_insert(
        &self,
        a: AccountUuid,
        mut delivery: Delivery<'_>,
        random: &dyn Fn() -> Option<[u8; 16]>,
    ) -> Result<(), Inserted> {
        let size = size_bytes(&delivery);
        self.ask_first(a, &delivery, size)?;
        let blob = BlobId(random().ok_or(Inserted::Failed)?);
        self.store_blob(a, blob, &mut delivery)?;
        match self.store_row(a, blob, &delivery, size) {
            Ok(()) => Ok(()),
            Err(Ended::RolledBack(why)) => {
                self.drop_blob(a, blob);
                Err(why)
            }
            Err(Ended::Unknown(why)) => Err(why),
        }
    }

    /// Ends a delivery that must fail before its body is read. This only saves work: the transaction decides.
    fn ask_first(
        &self,
        a: AccountUuid,
        delivery: &Delivery<'_>,
        size: i64,
    ) -> Result<(), Inserted> {
        let lease = self.reader(a)?;
        self.step(Step::Ask, Some(&lease.0))?;
        refuse_known(&lease.0, delivery)?;
        find_mailbox(&lease.0, delivery.mailbox)?;
        let sql = "SELECT limit_bytes - used_bytes FROM quota WHERE id = 1";
        let room: i64 = lease.0.query_row(sql, [], |row| row.get(0))?;
        if size > room {
            return Err(Inserted::OverQuota);
        }
        Ok(())
    }

    /// Step 1. After success the whole blob is on the disk.
    fn store_blob(
        &self,
        a: AccountUuid,
        blob: BlobId,
        delivery: &mut Delivery<'_>,
    ) -> Result<(), Inserted> {
        for field in [delivery.pkesk, delivery.envelope, delivery.routing] {
            if !delivery.budget.charge(field.len()) {
                return Err(Inserted::OverBudget);
            }
        }
        let mut body = Announced {
            body: &mut *delivery.body,
            left: delivery.body_length,
        };
        self.step(Step::WriteBlob, None)?;
        self.blobs.put_tmp(a, blob, &mut body, delivery.budget)?;
        let named = self.step(Step::NameBlob, None);
        named
            .and_then(|()| self.blobs.commit(a, blob))
            .map_err(|error| {
                // The temporary file is this call's own. A file with the final name may be the body of another
                // message: `commit` itself removes one of ours.
                if error != StoreError::BlobExists {
                    self.blobs.drop_tmp(a, blob);
                }
                error.into()
            })
    }

    /// Only for a blob that this call named and that no row can name. If it fails, the sweep takes the blob.
    fn drop_blob(&self, a: AccountUuid, blob: BlobId) {
        self.step(Step::DropBlob, None)
            .and_then(|()| self.blobs.delete(a, blob))
            .ok();
    }

    /// Steps 2 and 3.
    fn store_row(
        &self,
        a: AccountUuid,
        blob: BlobId,
        delivery: &Delivery<'_>,
        size: i64,
    ) -> Result<(), Ended> {
        let not_begun = |why: StoreError| Ended::RolledBack(why.into());
        let lease = self.writer(a).map_err(not_begun)?;
        self.step(Step::Begin, Some(&lease.0)).map_err(not_begun)?;
        // Dropped, it rolls back too, but does not say whether that worked.
        let transaction = Transaction::new_unchecked(&lease.0, TransactionBehavior::Immediate)
            .map_err(|error| not_begun(error.into()))?;

        if let Err(why) = self.write_rows(&transaction, a, blob, delivery, size) {
            let undone = self
                .step(Step::RollBack, Some(&transaction))
                // Asks first whether a transaction is open: on a full disk SQLite has rolled back by itself.
                .and_then(|()| Ok(transaction.finish()?));
            if undone.is_err() {
                self.unsettle(a);
                return Err(Ended::Unknown(why));
            }
            return Err(Ended::RolledBack(why));
        }

        self.step(Step::Commit, Some(&transaction))
            .and_then(|()| Ok(transaction.commit()?))
            .and_then(|()| self.step(Step::Committed, Some(&lease.0)))
            .map_err(|error| {
                // Before the lease ends, so that nobody uses the account in between.
                self.unsettle(a);
                Ended::Unknown(match error {
                    StoreError::NoSpace => Inserted::NoSpace,
                    _ => Inserted::CommitFailed,
                })
            })
    }

    /// The statements of SCR-038, "The transaction of step 2", in their order.
    fn write_rows(
        &self,
        conn: &Connection,
        a: AccountUuid,
        blob: BlobId,
        delivery: &Delivery<'_>,
        size: i64,
    ) -> Result<(), Inserted> {
        let step = |step| self.step(step, Some(conn));
        step(Step::Begun)?;
        refuse_known(conn, delivery)?;
        let mailbox = find_mailbox(conn, delivery.mailbox)?;
        let sql = "SELECT last_change + 1 FROM state WHERE type = 2";
        let change: i64 = conn.query_row(sql, [], |row| row.get(0))?;
        step(Step::Email)?;
        conn.execute(
            "INSERT INTO email(id, blob_id, pkesk, envelope, routing, received_hour, size_bucket, size_bytes, edge_sig, seal_epoch, created_change)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?1)",
            params![
                change,
                &blob.0[..],
                delivery.pkesk,
                delivery.envelope,
                delivery.routing,
                delivery.received_hour,
                delivery.size_bucket,
                size,
                &delivery.edge_sig[..],
                delivery.seal_epoch,
            ],
        )?;
        step(Step::Link)?;
        let sql = "INSERT INTO email_mailbox VALUES(?1, ?2)";
        conn.execute(sql, [change, mailbox])?;
        step(Step::State)?;
        let sql = "UPDATE state SET last_change = ?1 WHERE type = 2";
        conn.execute(sql, [change])?;
        step(Step::Log)?;
        let sql = "INSERT INTO changelog VALUES(2, ?1, ?1, 1)";
        conn.execute(sql, [change])?;
        step(Step::Charge)?;
        charge_quota(conn, size)?;
        step(Step::Remember)?;
        conn.execute(
            "INSERT INTO ingest_dedupe VALUES(?1, ?2)",
            params![&delivery.id[..], hour(delivery.now)],
        )?;
        step(Step::FindBlob)?;
        // Last: a sweep may have taken the blob while this call waited for the writer.
        self.blobs.get(a, blob)?;
        Ok(())
    }
}

fn refuse_known(conn: &Connection, delivery: &Delivery<'_>) -> Result<(), Inserted> {
    let sql = "SELECT 1 FROM ingest_dedupe WHERE delivery_id = ?1";
    let known = conn
        .query_row(sql, [&delivery.id[..]], |_| Ok(()))
        .optional()?;
    known.map_or(Ok(()), |()| Err(Inserted::StoredAlready))
}

fn find_mailbox(conn: &Connection, role: Role) -> Result<i64, Inserted> {
    let sql = "SELECT id FROM mailbox WHERE role = ?1 ORDER BY id LIMIT 1";
    let id = conn
        .query_row(sql, [role.name()], |row| row.get(0))
        .optional()?;
    id.ok_or(Inserted::NoMailbox)
}

fn charge_quota(conn: &Connection, size: i64) -> Result<(), Inserted> {
    let sql = "UPDATE quota SET used_bytes = used_bytes + ?1 WHERE id = 1";
    match conn.execute(sql, [size]).map_err(StoreError::from) {
        Ok(1) => Ok(()),
        // Without its row the account would have no limit.
        Ok(_) => Err(Inserted::Failed),
        Err(StoreError::Database(ffi::SQLITE_CONSTRAINT_CHECK)) => Err(Inserted::OverQuota),
        Err(why) => Err(why.into()),
    }
}

/// What the quota is charged: the stored length of the four parts (SCR-038, decision 2). Never negative. A sum
/// that no integer of `SQLite` holds becomes the largest one: no body has such a length, so none is stored.
fn size_bytes(delivery: &Delivery<'_>) -> i64 {
    [delivery.pkesk, delivery.envelope, delivery.routing]
        .iter()
        .map(|field| i64::try_from(field.len()).unwrap_or(i64::MAX))
        .fold(
            i64::try_from(delivery.body_length).unwrap_or(i64::MAX),
            i64::saturating_add,
        )
}

/// Whole hours since 1970, rounded down. A time before that is hour 0.
fn hour(now: SystemTime) -> i64 {
    let seconds = now
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    i64::try_from(seconds / 3600).unwrap_or(i64::MAX)
}

/// A body that fails when it ends before the announced length or goes on after it.
struct Announced<'a> {
    body: &'a mut dyn Read,
    left: u64,
}

impl Read for Announced<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let length = self.body.read(buffer)?;
        if length == 0 && self.left > 0 {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        self.left = u64::try_from(length)
            .ok()
            .and_then(|length| self.left.checked_sub(length))
            .ok_or(ErrorKind::InvalidData)?;
        Ok(length)
    }
}
