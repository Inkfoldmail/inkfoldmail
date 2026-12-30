//! How a `/set` runs (SCR-061, 1.5): one transaction for the call, and a savepoint for each entry.

use rusqlite::{Connection, Transaction, TransactionBehavior};

use super::read::ItemType;
use super::{AccountStore, Step};
use crate::{AccountUuid, StoreError};

/// What a patch does to a value that can be missing.
#[derive(Clone, Copy)]
pub enum Edit<T> {
    Keep,
    Clear,
    Set(T),
}

/// What a `/set` did. Each list is in the order in which its entries were given.
// No `Debug`: what an account holds must not reach a log (INV-7).
pub struct SetDone<E> {
    pub old_state: i64,
    pub new_state: i64,
    /// The ids of the new items.
    pub created: Vec<Result<i64, E>>,
    pub updated: Vec<Result<(), E>>,
    pub destroyed: Vec<Result<(), E>>,
}

/// The values of `changelog.op` (SCR-038, decision 1).
#[derive(Clone, Copy)]
pub(super) enum Op {
    Created = 1,
    Updated = 2,
    Destroyed = 3,
}

impl AccountStore {
    /// `entries` does each entry with [`entry`](Self::entry) and notes what became of it. `answer` gets the
    /// result before the commit; with `None` from it nothing is done.
    ///
    /// # Errors
    /// [`StoreError::StateMismatch`] if `of` has another state than `if_in_state`. [`StoreError::CommitFailed`]
    /// for every failure of the commit. After any other error nothing is done.
    pub(super) fn set<E, T>(
        &self,
        a: AccountUuid,
        of: ItemType,
        if_in_state: Option<i64>,
        entries: impl FnOnce(&mut Transaction<'_>, &mut SetDone<E>) -> Result<(), StoreError>,
        answer: impl FnOnce(&SetDone<E>) -> Option<T>,
    ) -> Result<Option<T>, StoreError> {
        let lease = self.writer(a)?;
        self.step(Step::Begin, Some(&lease.0))?;
        let mut transaction = Transaction::new_unchecked(&lease.0, TransactionBehavior::Immediate)?;
        match self.set_in(&mut transaction, of, if_in_state, entries, answer) {
            Ok(Some(answer)) => match self.commit(a, &lease.0, transaction) {
                Ok(()) => Ok(Some(answer)),
                Err(_) => Err(StoreError::CommitFailed),
            },
            not_done => {
                // The first failure is the answer.
                self.roll_back(a, transaction).ok();
                not_done
            }
        }
    }

    fn set_in<E, T>(
        &self,
        transaction: &mut Transaction<'_>,
        of: ItemType,
        if_in_state: Option<i64>,
        entries: impl FnOnce(&mut Transaction<'_>, &mut SetDone<E>) -> Result<(), StoreError>,
        answer: impl FnOnce(&SetDone<E>) -> Option<T>,
    ) -> Result<Option<T>, StoreError> {
        self.step(Step::Begun, Some(transaction))?;
        let old_state = last_change(transaction, of)?;
        if if_in_state.is_some_and(|state| state != old_state) {
            return Err(StoreError::StateMismatch);
        }
        let mut done = SetDone {
            old_state,
            new_state: old_state,
            created: Vec::new(),
            updated: Vec::new(),
            destroyed: Vec::new(),
        };
        entries(transaction, &mut done)?;
        done.new_state = last_change(transaction, of)?;
        self.step(Step::Answer, Some(transaction))?;
        // If `answer` panics, the drop of the transaction rolls it back. A rollback that fails there is not
        // reported, so it does not unsettle the account.
        Ok(answer(&done))
    }

    /// Does one entry, or takes back all that it wrote if it is refused.
    ///
    /// # Errors
    /// An error of the database is no refusal: it ends the whole call.
    pub(super) fn entry<T, E>(
        &self,
        transaction: &mut Transaction<'_>,
        run: impl FnOnce(&Connection) -> Result<Result<T, E>, StoreError>,
    ) -> Result<Result<T, E>, StoreError> {
        let savepoint = transaction.savepoint()?;
        self.step(Step::Entry, Some(&savepoint))?;
        let done = run(&savepoint)?;
        self.step(Step::EndEntry, Some(&savepoint))?;
        if done.is_ok() {
            savepoint.commit()?;
        } else {
            savepoint.finish()?;
        }
        Ok(done)
    }

    /// The next `change_id` of a type. A new item takes it as its id (SCR-038, decision 3).
    pub(super) fn next_change(&self, conn: &Connection, of: ItemType) -> Result<i64, StoreError> {
        let sql =
            "UPDATE state SET last_change = last_change + 1 WHERE type = ?1 RETURNING last_change";
        let change = conn.query_row(sql, [of.number()], |row| row.get(0))?;
        self.step(Step::State, Some(conn))?;
        Ok(change)
    }

    pub(super) fn log(
        &self,
        conn: &Connection,
        of: ItemType,
        change: i64,
        item: i64,
        op: Op,
    ) -> Result<(), StoreError> {
        self.step(Step::Log, Some(conn))?;
        let sql = "INSERT INTO changelog(type, change_id, item_id, op) VALUES(?1, ?2, ?3, ?4)";
        conn.execute(sql, [of.number(), change, item, op as i64])?;
        Ok(())
    }
}

pub(super) fn last_change(conn: &Connection, of: ItemType) -> Result<i64, StoreError> {
    let sql = "SELECT last_change FROM state WHERE type = ?1";
    Ok(conn.query_row(sql, [of.number()], |row| row.get(0))?)
}
