//! How many requests of one account run at once: uploads, and calls of the API.

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// Those that run now. An account without one is not in the table.
type Table<K> = Mutex<HashMap<K, usize>>;

/// Some places for each account.
pub struct Places<K> {
    each: usize,
    pub running: Arc<Table<K>>,
}

/// One place. Dropping it frees the place. It owns its part of the table, so it can move into the thread that does
/// the work.
pub struct Place<K: Eq + Hash> {
    running: Arc<Table<K>>,
    account: K,
}

impl<K: Clone + Eq + Hash> Places<K> {
    pub fn new(each: usize) -> Self {
        Self {
            each,
            running: Arc::default(),
        }
    }

    /// `None` at once if the account has no place free.
    pub fn take(&self, account: K) -> Option<Place<K>> {
        let mut running = self.running();
        let here = running.get(&account).copied().unwrap_or_default();
        if here >= self.each {
            return None;
        }
        running.insert(account.clone(), here + 1);
        Some(Place {
            running: Arc::clone(&self.running),
            account,
        })
    }

    pub fn running(&self) -> MutexGuard<'_, HashMap<K, usize>> {
        lock(&self.running)
    }
}

impl<K: Eq + Hash> Drop for Place<K> {
    fn drop(&mut self) {
        let mut running = lock(&self.running);
        match running.get_mut(&self.account) {
            Some(here) if *here > 1 => *here -= 1,
            _ => {
                running.remove(&self.account);
            }
        }
    }
}

fn lock<K>(table: &Table<K>) -> MutexGuard<'_, HashMap<K, usize>> {
    // Nothing can panic between two changes, so the counts are right even then.
    table.lock().unwrap_or_else(PoisonError::into_inner)
}
