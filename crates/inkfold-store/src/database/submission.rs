//! What a member sends, until the edge has it: create, cancel and read (SCR-061, sections 5 and 6). The states
//! after `queued` are set by the calls without a user (card T25b2).

use std::cell::RefCell;
use std::num::NonZeroUsize;
use std::time::SystemTime;

use rusqlite::{Connection, OptionalExtension, Row, Transaction, params};

use super::limit::give_back;
use super::read::{all, begin};
use super::set::SetDone;
use super::upload::NO_TYPE;
use super::{AccountStore, Step, seconds};
use crate::blobs::BlobStore;
use crate::{AccountUuid, BlobId, StoreError};

/// How many submissions of an account may be `held` or `queued` (SCR-061, section 5).
const MOST_WAITING: i64 = 2_000;
/// The longest hold, in seconds: 7 days (SCR-061, section 5).
const LONGEST_HOLD: i64 = 604_800;

/// A submission to create. Without `Debug`, as everything here that an account holds (INV-7).
pub struct NewSubmission {
    /// The client's: it is also inside the sealed bytes.
    pub id: [u8; 16],
    /// An upload of this account.
    pub blob: BlobId,
    pub key_id: [u8; 32],
    /// Whether `key_id` names a key that is valid now. The keys are in `system.db`, so the caller has to say it; the
    /// store refuses in the order of SCR-061.
    pub key_is_valid: bool,
    /// 1 to 100. Another number fails the whole call.
    pub recipients: u8,
    /// Whole seconds since 1970.
    pub hold_until: Option<i64>,
}

/// What to do in one transaction: first create, then cancel, each in the order given.
pub struct SubmissionSet<'a> {
    pub create: &'a [NewSubmission],
    /// Ids of submissions.
    pub cancel: &'a [[u8; 16]],
    pub now: SystemTime,
}

/// The result of each entry, in the order given.
#[derive(Default)]
pub struct SubmissionSetDone {
    /// `held` or `queued`.
    pub created: Vec<Result<&'static str, SubmissionRefused>>,
    pub canceled: Vec<Result<(), SubmissionRefused>>,
}

/// Why an entry was not done: the first that holds, in this order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubmissionRefused {
    /// The account has or had a submission with this id.
    Exists,
    /// 2,000 are `held` or `queued`.
    TooMany,
    /// More than 7 days.
    HoldTooLong,
    KeyNotValid,
    /// The account has no upload of this name, or it is empty, used, expired or lost.
    NoSuchUpload,
    /// For a cancel.
    NotFound,
    /// For a cancel: the edge may have it, or it is final.
    CannotUnsend,
}

/// What is told of a submission.
pub struct Submission {
    pub id: [u8; 16],
    pub recipients: u8,
    /// Whole seconds since 1970, as `updated`.
    pub hold_until: Option<i64>,
    /// `held`, `queued`, `sending`, `delivered`, `failed`, `canceled` or `unknown`.
    pub state: String,
    /// `keyExpired`, `refused` or `undelivered`, if the state is `failed`.
    pub failure: Option<String>,
    /// When the state last changed.
    pub updated: i64,
}

impl AccountStore {
    pub(crate) fn set_submissions<T>(
        &self,
        a: AccountUuid,
        set: &SubmissionSet<'_>,
        answer: impl FnOnce(&SubmissionSetDone) -> Option<T>,
    ) -> Result<Option<T>, StoreError> {
        let now = seconds(set.now);
        let mut freed = Vec::new();
        // Beside the runner's own lists: those have a number for each new item, and a submission has none.
        let results = RefCell::new(SubmissionSetDone::default());
        let entries = |transaction: &mut Transaction<'_>, _: &mut SetDone<SubmissionRefused>| {
            let sql = "SELECT count(*) FROM submission WHERE state IN('held','queued')";
            let mut waiting: i64 = transaction.query_row(sql, [], |row| row.get(0))?;
            for new in set.create {
                let created = self.entry(transaction, |conn| {
                    self.create_submission(conn, a, new, waiting, now)
                })?;
                waiting += i64::from(created.is_ok());
                results.borrow_mut().created.push(created);
            }
            for id in set.cancel {
                let canceled = self.entry(transaction, |conn| {
                    self.cancel_submission(conn, id, now, &mut freed)
                })?;
                results.borrow_mut().canceled.push(canceled);
            }
            Ok(())
        };
        let answered = self.set(a, NO_TYPE, None, entries, |_| answer(&results.borrow()))?;
        if answered.is_some() {
            for blob in freed {
                // If it fails, the sweep takes the file.
                self.drop_unnamed(a, blob).ok();
            }
        }
        Ok(answered)
    }

    /// The upload becomes the submission: its row goes, and its file and its charge stay.
    fn create_submission(
        &self,
        conn: &Connection,
        a: AccountUuid,
        new: &NewSubmission,
        waiting: i64,
        now: i64,
    ) -> Result<Result<&'static str, SubmissionRefused>, StoreError> {
        let sql = "SELECT EXISTS(SELECT 1 FROM submission WHERE id = ?1)";
        if conn.query_row(sql, [&new.id[..]], |row| row.get(0))? {
            return Ok(Err(SubmissionRefused::Exists));
        }
        if waiting >= MOST_WAITING {
            return Ok(Err(SubmissionRefused::TooMany));
        }
        let held = new.hold_until.is_some_and(|until| until > now);
        if held && new.hold_until > Some(now.saturating_add(LONGEST_HOLD)) {
            return Ok(Err(SubmissionRefused::HoldTooLong));
        }
        if !new.key_is_valid {
            return Ok(Err(SubmissionRefused::KeyNotValid));
        }
        // An empty one can be no sealed message, and the table refuses it too.
        let sql = "SELECT size FROM upload WHERE blob_id = ?1 AND expires > ?2 AND size > 0";
        let found = conn.query_row(sql, params![&new.blob.0[..], now], |row| row.get(0));
        let Some(size) = found.optional()? else {
            return Ok(Err(SubmissionRefused::NoSuchUpload));
        };
        let size: i64 = size;
        self.step(Step::FindBlob, Some(conn))?;
        // No sweep can take it before the commit: it would need the lock that this transaction holds.
        match self.blobs.get(a, new.blob) {
            Ok(_) => {}
            Err(StoreError::NoSuchBlob) => return Ok(Err(SubmissionRefused::NoSuchUpload)),
            Err(why) => return Err(why),
        }
        self.step(Step::Upload, Some(conn))?;
        let sql = "DELETE FROM upload WHERE blob_id = ?1";
        conn.execute(sql, [&new.blob.0[..]])?;
        self.step(Step::Submission, Some(conn))?;
        let state = if held { "held" } else { "queued" };
        conn.execute(
            "INSERT INTO submission(id, blob_id, size_bytes, key_id, rcpt_count, hold_until, state, created, updated)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)",
            params![
                &new.id[..],
                &new.blob.0[..],
                size,
                &new.key_id[..],
                new.recipients,
                new.hold_until,
                state,
                now,
            ],
        )?;
        Ok(Ok(state))
    }

    /// `freed` gets the blob, which may be deleted after the commit.
    fn cancel_submission(
        &self,
        conn: &Connection,
        id: &[u8; 16],
        now: i64,
        freed: &mut Vec<BlobId>,
    ) -> Result<Result<(), SubmissionRefused>, StoreError> {
        let sql = "SELECT state, blob_id, size_bytes FROM submission WHERE id = ?1";
        let found = conn.query_row(sql, [&id[..]], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        });
        let found: Option<(String, Option<[u8; 16]>, i64)> = found.optional()?;
        let Some((state, blob, size)) = found else {
            return Ok(Err(SubmissionRefused::NotFound));
        };
        match state.as_str() {
            "held" | "queued" => {}
            "canceled" => return Ok(Ok(())),
            _ => return Ok(Err(SubmissionRefused::CannotUnsend)),
        }
        self.step(Step::Submission, Some(conn))?;
        let sql =
            "UPDATE submission SET state = 'canceled', blob_id = NULL, size_bytes = 0, updated = ?2
                   WHERE id = ?1";
        conn.execute(sql, params![&id[..], now])?;
        self.step(Step::Charge, Some(conn))?;
        give_back(conn, size)?;
        freed.extend(blob.map(BlobId));
        Ok(Ok(()))
    }

    pub(crate) fn submissions(
        &self,
        a: AccountUuid,
        ids: &[[u8; 16]],
    ) -> Result<Vec<Submission>, StoreError> {
        let lease = self.reader(a)?;
        let transaction = begin(&lease)?;
        let mut statement = transaction.prepare(
            "SELECT id, rcpt_count, hold_until, state, failure, updated FROM submission WHERE id = ?1",
        )?;
        let mut list = Vec::new();
        for id in ids {
            list.extend(statement.query_row([&id[..]], read).optional()?);
        }
        Ok(list)
    }

    pub(crate) fn open_submissions(
        &self,
        a: AccountUuid,
        most: NonZeroUsize,
    ) -> Result<Vec<Submission>, StoreError> {
        let most = i64::try_from(most.get()).unwrap_or(i64::MAX);
        let sql = "SELECT * FROM (
                       SELECT id, rcpt_count, hold_until, state, failure, updated FROM submission
                       WHERE state NOT IN('delivered','failed','canceled')
                       ORDER BY updated DESC, id LIMIT ?1
                   ) ORDER BY id";
        all(&self.reader(a)?.0, sql, [most], read)
    }
}

fn read(row: &Row<'_>) -> rusqlite::Result<Submission> {
    Ok(Submission {
        id: row.get(0)?,
        recipients: row.get(1)?,
        hold_until: row.get(2)?,
        state: row.get(3)?,
        failure: row.get(4)?,
        updated: row.get(5)?,
    })
}
