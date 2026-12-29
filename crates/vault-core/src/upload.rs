//! The one way to store an upload: who may, how large, and how many at once (B5.6).

use std::collections::HashMap;
use std::io::Read;
use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::ports::{AccountId, Door, Refusal, Store, Stored};

/// `maxSizeUpload`: 72 MiB.
const MOST_BYTES: u64 = 72 * 1024 * 1024;
/// `maxConcurrentUpload`, for each account (card T20, OP-3).
const PER_ACCOUNT: usize = 4;

/// Stores `body` in the account that the door gives. No byte of it is read before the store has it.
///
/// `declared` is the length that the request states, for an early refusal only.
pub fn upload(
    door: &impl Door,
    places: &Places,
    store: &impl Store,
    named: AccountId,
    declared: Option<u64>,
    body: &mut dyn Read,
) -> Result<Stored, Refusal> {
    let account = door.enter(named)?;
    if declared.is_some_and(|bytes| bytes > MOST_BYTES) {
        return Err(Refusal::TooLarge);
    }
    let _place = places.take(account).ok_or(Refusal::TooManyUploads)?;
    store.put(account, body, MOST_BYTES)
}

/// The uploads that run now. An account without one is not in the table.
#[derive(Default)]
pub struct Places {
    running: Mutex<HashMap<AccountId, usize>>,
}

/// The place of one upload. Dropping it frees the place.
struct Place<'a> {
    places: &'a Places,
    account: AccountId,
}

impl Places {
    /// `None` at once if the account has no place free.
    fn take(&self, account: AccountId) -> Option<Place<'_>> {
        let mut running = self.running();
        let here = running.get(&account).copied().unwrap_or_default();
        if here >= PER_ACCOUNT {
            return None;
        }
        running.insert(account, here + 1);
        Some(Place {
            places: self,
            account,
        })
    }

    fn running(&self) -> MutexGuard<'_, HashMap<AccountId, usize>> {
        // Nothing can panic between two changes, so the counts are right even then.
        self.running.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        let mut running = self.places.running();
        match running.get_mut(&self.account) {
            Some(here) if *here > 1 => *here -= 1,
            _ => {
                running.remove(&self.account);
            }
        }
    }
}

#[cfg(test)]
mod tests;
