//! One lock for each account (SCR-071, decision 5, "One lock"): the calls that change an account's logins, keys or
//! devices hold it over their checks and writes.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use inkfold_wire::AccountId;
use tokio::sync::{Mutex as Lock, OwnedMutexGuard};

#[derive(Default)]
pub(crate) struct AccountLocks(
    // shortcut: an entry stays for ever; an install has at most some hundreds of accounts.
    Mutex<HashMap<AccountId, Arc<Lock<()>>>>,
);

impl AccountLocks {
    /// Waits until this account is free. The guard may move into a blocking thread.
    pub(crate) async fn lock(&self, account: AccountId) -> OwnedMutexGuard<()> {
        let lock = {
            let mut locks = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            Arc::clone(locks.entry(account).or_default())
        };
        lock.lock_owned().await
    }
}
