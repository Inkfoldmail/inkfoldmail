//! Orders that touch `system.db` and another database (B5.5, rule 2; SCR-072, change 2). An intent is written
//! first. Then the other database changes, and one transaction here makes the change of `system.db` and marks the
//! intent. After a crash, [`SystemDb::run_intents`] does what is left.

use rusqlite::types::ValueRef;
use rusqlite::{Connection, OptionalExtension, Row, Transaction, TransactionBehavior};

use super::audit::{self, Action};
use super::budget::Budget;
use super::{AccountId, SystemDb, SystemError, account, lock};

/// A limit of an account in bytes, 0 to 2^53 - 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuotaLimit(i64);

impl QuotaLimit {
    /// None for a number below 0 or above 2^53 - 1.
    #[must_use]
    pub fn new(bytes: i64) -> Option<Self> {
        (0..1 << 53).contains(&bytes).then_some(Self(bytes))
    }

    #[must_use]
    pub fn get(self) -> i64 {
        self.0
    }
}

/// What an intent orders. It has no `Debug`, so that no log line shows an id.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Order {
    /// `quotaLimit`: set the limit in the store. `by` is the account that asked.
    QuotaLimit { limit: QuotaLimit, by: AccountId },
    /// `aliasKill`: `address.hmac_addr` as it stands.
    AliasKill([u8; 32]),
}

/// The longest payload of the two kinds, which is that of `aliasKill`.
const LONGEST: usize = 32;

impl Order {
    fn encode(self) -> (&'static str, Vec<u8>) {
        match self {
            Self::QuotaLimit {
                limit,
                by: AccountId(by),
            } => ("quotaLimit", [&limit.0.to_be_bytes()[..], &by].concat()),
            Self::AliasKill(hmac) => ("aliasKill", hmac.into()),
        }
    }

    /// None if the kind is unknown or the payload is not one of that kind, or is longer than the budget: a
    /// damaged row.
    pub(super) fn decode(
        kind: ValueRef<'_>,
        payload: ValueRef<'_>,
        budget: &mut Budget,
    ) -> Option<Self> {
        let ValueRef::Blob(payload) = payload else {
            return None;
        };
        budget.charge(payload.len())?;
        match kind {
            ValueRef::Text(b"quotaLimit") => {
                let (limit, by) = payload.split_first_chunk()?;
                Some(Self::QuotaLimit {
                    limit: QuotaLimit::new(i64::from_be_bytes(*limit))?,
                    by: AccountId(by.try_into().ok()?),
                })
            }
            ValueRef::Text(b"aliasKill") => Some(Self::AliasKill(payload.try_into().ok()?)),
            _ => None,
        }
    }
}

/// What came of an order in the other database.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Applied {
    /// It is done there, now or before. The change of `system.db` follows.
    Done,
    /// It will never be done. The intent fails, and `system.db` does not change.
    Refused,
    /// Not now. The intent waits, and with it the later ones of its account.
    Later,
}

/// An intent that a call works on. As long as this lives, the replay leaves the intent and the later ones of its
/// account alone. Dropped without an end, also by a panic, it leaves the intent to the replay.
pub(super) struct Held<'a> {
    db: &'a SystemDb,
    id: i64,
    account: AccountId,
    order: Order,
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        let mut held = lock(&self.db.held);
        if let Some(at) = held.iter().position(|id| *id == self.id) {
            held.swap_remove(at);
        }
    }
}

impl Held<'_> {
    /// Applies the order and ends the intent. `apply` is not called if the account is deleted or not there, which is
    /// [`Applied::Refused`], or if an older intent of the account waits, which is [`Applied::Later`].
    pub(super) fn run(
        self,
        now: i64,
        apply: &mut dyn FnMut(AccountId, &Order) -> Applied,
        step: &mut dyn FnMut(),
    ) -> Result<Applied, SystemError> {
        let (first, alive) = {
            let reader = lock(&self.db.reader);
            let first: bool = reader.query_row(
                "SELECT NOT EXISTS(SELECT 1 FROM main.intent \
                 WHERE account_uuid=?1 AND state='pending' AND id<?2)",
                (self.account.0, self.id),
                |row| row.get(0),
            )?;
            (first, alive(&reader, self.account)?)
        };
        let answer = match (first, alive) {
            (false, _) => Applied::Later,
            (true, false) => Applied::Refused,
            (true, true) => apply(self.account, &self.order),
        };
        step();
        self.end(now, answer, step)
    }

    /// Ends the intent in one transaction with its change and gives back what became of it: an order of an account
    /// that is deleted by now is [`Applied::Refused`]. After an error the intent waits for the replay.
    ///
    /// [`SystemError::DamagedRow`] if the row is not pending any more or not the order of this hold. Nothing changes.
    ///
    /// `step` is called between the steps, for the crash test.
    pub(super) fn end(
        self,
        now: i64,
        answer: Applied,
        step: &mut dyn FnMut(),
    ) -> Result<Applied, SystemError> {
        if answer == Applied::Later {
            return Ok(answer);
        }
        let mut writer = lock(&self.db.writer);
        let transaction = Transaction::new(&mut writer, TransactionBehavior::Immediate)?;
        step();
        let done = answer == Applied::Done && alive(&transaction, self.account)?;
        let (kind, payload) = self.order.encode();
        // The whole order and not the id alone: the id of one that was rolled back goes to the next one.
        let marked = transaction.execute(
            "UPDATE main.intent SET state=?2 WHERE id=?1 AND state='pending' \
             AND account_uuid=?3 AND kind=?4 AND payload=?5",
            (
                self.id,
                if done { "applied" } else { "failed" },
                self.account.0,
                kind,
                payload,
            ),
        )?;
        if marked == 0 {
            return Err(SystemError::DamagedRow);
        }
        step();
        if done {
            self.change(&transaction, now, step)?;
        }
        step();
        transaction.commit()?;
        step();
        Ok(if done {
            Applied::Done
        } else {
            Applied::Refused
        })
    }

    fn change(
        &self,
        transaction: &Transaction<'_>,
        now: i64,
        step: &mut dyn FnMut(),
    ) -> Result<(), SystemError> {
        let AccountId(account) = self.account;
        match self.order {
            Order::QuotaLimit { limit, by } => {
                transaction.execute(
                    "UPDATE main.account SET quota_bytes=?2, updated=?3 WHERE uuid=?1",
                    (account, limit.0, now),
                )?;
                step();
                let action = Action::QuotaChanged(limit);
                audit::append(transaction, now, Some(by), self.account, action)
            }
            Order::AliasKill(hmac) => {
                transaction.execute(
                    "UPDATE main.address SET state='killed' \
                     WHERE hmac_addr=?1 AND account_uuid=?2 AND kind='alias'",
                    (hmac, account),
                )?;
                Ok(())
            }
        }
    }
}

impl SystemDb {
    /// Writes an intent in the caller's transaction and holds it. The caller commits, or drops what this returns.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "orders are given by cards T32c3 and T32c4")
    )]
    pub(super) fn write_intent(
        &self,
        transaction: &Transaction<'_>,
        account: AccountId,
        order: Order,
    ) -> Result<Held<'_>, SystemError> {
        let (kind, payload) = order.encode();
        transaction.execute(
            "INSERT INTO main.intent(kind, account_uuid, payload, state) VALUES(?1, ?2, ?3, 'pending')",
            (kind, account.0, payload),
        )?;
        let id = transaction.last_insert_rowid();
        // Before the commit: from then on the replay sees the row.
        lock(&self.held).push(id);
        Ok(Held {
            db: self,
            id,
            account,
            order,
        })
    }

    /// The replay: ends every intent that can be ended, those of one account in the order they were written. `apply`
    /// makes the change in the other database and may be called again for one that was made before. No lock is
    /// held while it runs, and it may take its time. `now` is the time in seconds since 1970.
    ///
    /// An intent that a call is working on is left alone, and so is a damaged one, each with the later ones of its
    /// account. No account holds up another.
    ///
    /// # Errors
    ///
    /// The first failure of `SQLite`, or [`SystemError::DamagedRow`] if the audit chain takes no entry. The intent
    /// still waits then, and the other accounts had their turn. The call can be repeated.
    pub fn run_intents(
        &self,
        now: i64,
        mut apply: impl FnMut(AccountId, &Order) -> Applied,
    ) -> Result<(), SystemError> {
        self.run_intents_in_steps(now, &mut apply, &mut || {})
    }

    /// `step` is called between the steps, for the crash test.
    pub(super) fn run_intents_in_steps(
        &self,
        now: i64,
        apply: &mut dyn FnMut(AccountId, &Order) -> Applied,
        step: &mut dyn FnMut(),
    ) -> Result<(), SystemError> {
        let mut stopped = Vec::new();
        let mut result = Ok(());
        while let Some(held) = self.hold_next(&stopped)? {
            step();
            let account = held.account;
            match held.run(now, apply, step) {
                Ok(Applied::Done | Applied::Refused) => {}
                Ok(Applied::Later) => stopped.push(account),
                Err(error) => {
                    stopped.push(account);
                    result = result.and(Err(error));
                }
            }
        }
        result
    }

    /// Holds the oldest intent that nothing stops.
    fn hold_next(&self, stopped: &[AccountId]) -> Result<Option<Held<'_>>, SystemError> {
        // Over the whole search: an intent that ends meanwhile is let go only after its commit.
        let mut held = lock(&self.held);
        let reader = lock(&self.reader);
        // shortcut: each call reads the whole table, which only grows; an index needs an SCR.
        let mut statement = reader.prepare(
            "SELECT id, account_uuid, kind, payload FROM main.intent WHERE state='pending' ORDER BY id",
        )?;
        let mut rows = statement.query([])?;
        let mut stopped = stopped.to_vec();
        while let Some(row) = rows.next()? {
            // An order of nobody: it holds up no account.
            let Ok(account) = account(row.get_ref(1)?) else {
                continue;
            };
            if stopped.contains(&account) {
                continue;
            }
            let id = row.get(0)?;
            match decode(row)? {
                Some((_, order)) if !held.contains(&id) => {
                    held.push(id);
                    return Ok(Some(Held {
                        db: self,
                        id,
                        account,
                        order,
                    }));
                }
                _ => stopped.push(account),
            }
        }
        Ok(None)
    }
}

/// Columns 1 to 3 are the account, the kind and the payload. None if one of them is damaged.
fn decode(row: &Row<'_>) -> rusqlite::Result<Option<(AccountId, Order)>> {
    let order = Order::decode(row.get_ref(2)?, row.get_ref(3)?, &mut Budget::new(LONGEST));
    Ok(account(row.get_ref(1)?).ok().zip(order))
}

/// In every state: an ended row that is damaged is damage too.
pub(super) fn count_damaged(conn: &Connection) -> Result<u32, SystemError> {
    let mut statement = conn.prepare("SELECT id, account_uuid, kind, payload FROM main.intent")?;
    let mut rows = statement.query([])?;
    let mut count = 0;
    while let Some(row) = rows.next()? {
        count += u32::from(decode(row)?.is_none());
    }
    Ok(count)
}

/// Whether there is such an account and it is not deleted.
fn alive(conn: &Connection, AccountId(id): AccountId) -> Result<bool, SystemError> {
    let alive = conn
        .query_row(
            "SELECT state<>'deleted' FROM main.account WHERE uuid=?1",
            [id],
            |row| row.get(0),
        )
        .optional()?;
    Ok(alive.unwrap_or(false))
}
