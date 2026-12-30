//! *Set the limit* (SCR-038, decision 2): gives one account another quota.

use rusqlite::{Connection, Transaction, TransactionBehavior, ffi};

use super::{AccountStore, Step};
use crate::{AccountUuid, StoreError};

/// Every result of setting a limit. After [`Failed`](Self::Failed) and [`NoSpace`](Self::NoSpace) it is not
/// known which limit is in force. The same limit can be set again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitSet {
    Set,
    /// The account holds more than that. Its limit stays.
    BelowUse,
    NotMigrated,
    NoSuchAccount,
    Busy,
    NoSpace,
    Failed,
}

impl From<StoreError> for LimitSet {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::NotMigrated => Self::NotMigrated,
            StoreError::NoSuchAccount => Self::NoSuchAccount,
            StoreError::Busy => Self::Busy,
            StoreError::NoSpace => Self::NoSpace,
            _ => Self::Failed,
        }
    }
}

impl AccountStore {
    /// `limit` is in bytes. A negative one is a failure.
    pub(crate) fn set_limit(&self, a: AccountUuid, limit: i64) -> LimitSet {
        self.try_set_limit(a, limit)
            .map_or_else(|why| why, |()| LimitSet::Set)
    }

    fn try_set_limit(&self, a: AccountUuid, limit: i64) -> Result<(), LimitSet> {
        // The CHECK would refuse it with the same code as a limit below the use.
        if limit < 0 {
            return Err(LimitSet::Failed);
        }
        let lease = self.writer(a)?;
        self.step(Step::Begin, Some(&lease.0))?;
        let begun = Transaction::new_unchecked(&lease.0, TransactionBehavior::Immediate);
        let transaction = begun.map_err(StoreError::from)?;
        let sql = "UPDATE quota SET limit_bytes = ?1 WHERE id = 1";
        let refused = match update_quota(&transaction, sql, limit) {
            Ok(true) => None,
            Ok(false) => Some(LimitSet::BelowUse),
            Err(error) => Some(error.into()),
        };
        if let Some(why) = refused {
            // The first failure is the answer.
            self.roll_back(a, transaction).ok();
            return Err(why);
        }
        self.commit(a, &lease.0, transaction)
            .map_err(|error| match error {
                StoreError::NoSpace => LimitSet::NoSpace,
                _ => LimitSet::Failed,
            })
    }
}

/// Changes the one row of `quota`. False if a `CHECK` refuses it: the use would be above the limit.
pub(super) fn update_quota(conn: &Connection, sql: &str, value: i64) -> Result<bool, StoreError> {
    match conn.execute(sql, [value]).map_err(StoreError::from) {
        Ok(1) => Ok(true),
        // Without its row the account would have no limit.
        Ok(_) => Err(StoreError::Database(ffi::SQLITE_ERROR)),
        Err(StoreError::Database(ffi::SQLITE_CONSTRAINT_CHECK)) => Ok(false),
        Err(error) => Err(error),
    }
}

/// Takes `size` off what is used.
pub(super) fn give_back(conn: &Connection, size: i64) -> Result<(), StoreError> {
    let sql = "UPDATE quota SET used_bytes = used_bytes - ?1 WHERE id = 1";
    if update_quota(conn, sql, size)? {
        Ok(())
    } else {
        // The account was charged for less than it holds.
        Err(StoreError::Database(ffi::SQLITE_CONSTRAINT_CHECK))
    }
}
