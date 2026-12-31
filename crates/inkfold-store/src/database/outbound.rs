//! *Due*, *begin*, *read* and *settle* (card T25b2; SCR-005, sections 6 to 8; SCR-096): the calls without a user on
//! the queue of outgoing mail. No statement here names a table but `submission`, and `quota` through
//! [`give_back`]. No file is deleted: a row gives up its blob and its charge, and the sweep takes the file.

use std::io::{ErrorKind, Read};
use std::time::SystemTime;

use rusqlite::{Connection, OptionalExtension, Row, Transaction, TransactionBehavior, ffi, params};

use super::limit::give_back;
use super::read::all;
use super::{AccountStore, Step, seconds};
use crate::blobs::BlobStore;
use crate::{AccountUuid, BlobId, StoreError};

/// The column `state`. A failed row's reason is not given (OP-1).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum OutboundState {
    Held,
    Queued,
    Sending,
    Delivered,
    Failed,
    Canceled,
    Unknown,
}

/// One row of `submission`, and no other field. Without `Debug` (INV-7).
pub struct OutboundRow {
    pub id: [u8; 16],
    /// 0 when the row has no blob: the table's CHECK ties the two.
    pub size: i64,
    pub key_id: [u8; 32],
    pub hold_until: Option<i64>,
    pub state: OutboundState,
    pub edge_store: Option<i64>,
    /// Whole seconds since 1970, as `hold_until`.
    pub created: i64,
}

/// What *begin* may make of a `held` or `queued` row.
pub enum Begin {
    /// A `held` row whose time has come, or that has no `hold_until` (OP-2, OP-9).
    Queued,
    Sending {
        edge_store: i64,
    },
    KeyExpired,
}

/// What *settle* may write. No variant leads back to `held`, `queued`, `sending` or `canceled`.
pub enum Settle {
    /// `Accepted`: the row gives up the blob and the charge, the state stays.
    Relayed,
    Delivered,
    Undelivered,
    KeyExpired,
    Refused,
    /// OP-3.
    Unknown,
}

impl AccountStore {
    pub(crate) fn outbound_due(&self, a: AccountUuid) -> Result<Vec<OutboundRow>, StoreError> {
        let sql =
            "SELECT id, size_bytes, key_id, hold_until, state, edge_store, created FROM submission
                   WHERE state IN('held','queued','sending') ORDER BY id";
        all(&self.reader(a)?.0, sql, [], read_row)
    }

    pub(crate) fn outbound_begin(
        &self,
        a: AccountUuid,
        id: [u8; 16],
        step: Begin,
        now: SystemTime,
    ) -> Result<bool, StoreError> {
        let now = seconds(now);
        self.outbound_write(
            a,
            |conn| {
                let Some(row) = find(conn, id)? else {
                    return Ok(None);
                };
                let due = row.hold_until.is_none_or(|until| until <= now);
                let change = match (step, row.state) {
                    (Begin::Queued, OutboundState::Held) if due => Change::keep("queued"),
                    (Begin::Sending { edge_store }, OutboundState::Queued) => {
                        Change::sending(edge_store)
                    }
                    (Begin::Sending { edge_store }, OutboundState::Held) if due => {
                        Change::sending(edge_store)
                    }
                    (Begin::KeyExpired, OutboundState::Queued) => Change::failed("keyExpired"),
                    (Begin::KeyExpired, OutboundState::Held) if due => Change::failed("keyExpired"),
                    _ => return Ok(None),
                };
                Ok(Some((row, change)))
            },
            now,
        )
    }

    /// The connection is given back before the file is opened.
    pub(crate) fn outbound_read(
        &self,
        a: AccountUuid,
        id: [u8; 16],
    ) -> Result<Box<dyn Read + Send>, StoreError> {
        let lease = self.reader(a)?;
        let sql = "SELECT blob_id, size_bytes FROM submission
                   WHERE id = ?1 AND state = 'sending' AND blob_id IS NOT NULL";
        let found = lease
            .0
            .query_row(sql, [&id[..]], |row| Ok((row.get(0)?, row.get(1)?)));
        let found: Option<([u8; 16], i64)> = found.optional()?;
        drop(lease);
        let (blob, size) = found.ok_or(StoreError::NoSuchBlob)?;
        let (length, reader) = self.blobs.get(a, BlobId(blob)).map_err(|why| match why {
            // The row names it, so the file is lost.
            StoreError::NoSuchBlob => StoreError::Disk(ErrorKind::NotFound),
            why => why,
        })?;
        // Not the file that the row was charged for (OP-10).
        if u64::try_from(size) != Ok(length) {
            return Err(StoreError::Disk(ErrorKind::InvalidData));
        }
        Ok(reader)
    }

    pub(crate) fn outbound_settle(
        &self,
        a: AccountUuid,
        id: [u8; 16],
        now: SystemTime,
        decide: impl FnOnce(Option<&OutboundRow>) -> Option<Settle>,
    ) -> Result<bool, StoreError> {
        let now = seconds(now);
        self.outbound_write(
            a,
            |conn| {
                let row = find(conn, id)?;
                let what = decide(row.as_ref());
                let (Some(row), Some(what)) = (row, what) else {
                    return Ok(None);
                };
                let sending = row.state == OutboundState::Sending;
                // Without its blob the edge has said `Accepted`: a refusal then is a contradiction.
                let whole = sending && row.size > 0;
                let open = sending || row.state == OutboundState::Unknown;
                let change = match what {
                    Settle::Relayed if whole => Change::keep("sending").give_up(),
                    Settle::Delivered if open => Change::keep("delivered").give_up(),
                    Settle::Undelivered if open => Change::failed("undelivered"),
                    Settle::KeyExpired if whole => Change::failed("keyExpired"),
                    Settle::Refused if whole => Change::failed("refused"),
                    Settle::Unknown if sending => Change::keep("unknown").give_up(),
                    _ => return Ok(None),
                };
                Ok(Some((row, change)))
            },
            now,
        )
    }

    /// One write transaction: `choose` looks at the row and says what becomes of it. So of a cancel and a step to
    /// `sending` exactly one wins. `false`: nothing was written.
    fn outbound_write(
        &self,
        a: AccountUuid,
        choose: impl FnOnce(&Connection) -> Result<Option<(OutboundRow, Change)>, StoreError>,
        now: i64,
    ) -> Result<bool, StoreError> {
        let lease = self.writer(a)?;
        self.step(Step::Begin, Some(&lease.0))?;
        let transaction = Transaction::new_unchecked(&lease.0, TransactionBehavior::Immediate)?;
        let written = self.step(Step::Begun, Some(&transaction)).and_then(|()| {
            let Some((row, change)) = choose(&transaction)? else {
                return Ok(false);
            };
            self.change_row(&transaction, &row, &change, now)?;
            Ok(true)
        });
        match written {
            Ok(true) => match self.commit(a, &lease.0, transaction) {
                Ok(()) => Ok(true),
                Err(_) => Err(StoreError::CommitFailed),
            },
            not_written => {
                // The first failure is the answer.
                self.roll_back(a, transaction).ok();
                not_written
            }
        }
    }

    fn change_row(
        &self,
        conn: &Connection,
        row: &OutboundRow,
        change: &Change,
        now: i64,
    ) -> Result<(), StoreError> {
        self.step(Step::Submission, Some(conn))?;
        // On the right of `SET` a column has its old value, so `updated` moves only with the state.
        let sql =
            "UPDATE submission SET state = ?2, failure = ?3, edge_store = coalesce(?4, edge_store),
                       updated = iif(state = ?2, updated, ?5),
                       blob_id = iif(?6, NULL, blob_id), size_bytes = iif(?6, 0, size_bytes)
                   WHERE id = ?1";
        conn.execute(
            sql,
            params![
                &row.id[..],
                change.state,
                change.failure,
                change.edge_store,
                now,
                change.gives_up,
            ],
        )?;
        if change.gives_up {
            self.step(Step::Charge, Some(conn))?;
            give_back(conn, row.size)?;
        }
        Ok(())
    }
}

/// What becomes of a row.
struct Change {
    state: &'static str,
    failure: Option<&'static str>,
    /// `None` leaves the one that is there.
    edge_store: Option<i64>,
    /// The row gives up its blob and its charge.
    gives_up: bool,
}

impl Change {
    const fn keep(state: &'static str) -> Self {
        Self {
            state,
            failure: None,
            edge_store: None,
            gives_up: false,
        }
    }

    const fn sending(edge_store: i64) -> Self {
        Self {
            edge_store: Some(edge_store),
            ..Self::keep("sending")
        }
    }

    const fn failed(failure: &'static str) -> Self {
        Self {
            failure: Some(failure),
            ..Self::keep("failed").give_up()
        }
    }

    const fn give_up(self) -> Self {
        Self {
            gives_up: true,
            ..self
        }
    }
}

fn find(conn: &Connection, id: [u8; 16]) -> Result<Option<OutboundRow>, StoreError> {
    let sql =
        "SELECT id, size_bytes, key_id, hold_until, state, edge_store, created FROM submission
               WHERE id = ?1";
    Ok(conn.query_row(sql, [&id[..]], read_row).optional()?)
}

fn read_row(row: &Row<'_>) -> rusqlite::Result<OutboundRow> {
    let state: String = row.get(4)?;
    let state = match state.as_str() {
        "held" => OutboundState::Held,
        "queued" => OutboundState::Queued,
        "sending" => OutboundState::Sending,
        "delivered" => OutboundState::Delivered,
        "failed" => OutboundState::Failed,
        "canceled" => OutboundState::Canceled,
        "unknown" => OutboundState::Unknown,
        // The table's CHECK allows no other.
        _ => {
            return Err(rusqlite::Error::SqliteFailure(
                ffi::Error::new(ffi::SQLITE_MISMATCH),
                None,
            ));
        }
    };
    Ok(OutboundRow {
        id: row.get(0)?,
        size: row.get(1)?,
        key_id: row.get(2)?,
        hold_until: row.get(3)?,
        state,
        edge_store: row.get(5)?,
        created: row.get(6)?,
    })
}
