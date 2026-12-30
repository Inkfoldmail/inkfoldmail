//! The one way to store an upload: who may, how large, and how many at once (B5.6).

use std::io::Read;

/// For each account (card T20, OP-3).
pub use inkfold_jmap::MAX_CONCURRENT_UPLOAD as PER_ACCOUNT;

use crate::places::Places;
use crate::ports::{AccountId, Door, Refusal, Store, Stored};

/// `maxSizeUpload`: 72 MiB.
const MOST_BYTES: u64 = 72 * 1024 * 1024;

/// Stores `body` in the account that the door gives. No byte of it is read before the store has it.
///
/// `declared` is the length that the request states, for an early refusal only.
pub fn upload(
    door: &impl Door,
    places: &Places<AccountId>,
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

#[cfg(test)]
mod tests;
