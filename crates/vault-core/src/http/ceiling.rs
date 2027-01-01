//! The install's ceiling over the bytes of request bodies, of the values read from them and of unsent answers
//! (SCR-060, decision 2, and SCR-092).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::{Mutex as Line, Notify, OwnedMutexGuard};

/// The share of one answer of the API as written: up to 7,339,008 bytes of entries, then one more call of up to
/// 8,388,608, and the call ids and framing (SCR-143).
pub(super) const MOST_ANSWER: usize = 16_777_216;
/// The most elements of lists and members of objects in one request of the API (SCR-060, decision 2).
pub(super) const MOST_ITEMS: usize = 65_536;
/// What the values take for each item, beside their text: measured, and rounded up (SCR-092, O-1).
const EACH_ITEM: usize = 704;

/// What the values read from a body of this length can take beside their text: an item has two bytes or more
/// (SCR-092, decision 1).
pub(super) const fn hold(length: usize) -> usize {
    let half = length / 2;
    let items = if half < MOST_ITEMS { half } else { MOST_ITEMS };
    EACH_ITEM * items
}

pub(super) struct Ceiling {
    free: Mutex<usize>,
    freed: Notify,
    /// Whoever holds it is the first of the install that waits for an answer's share. Whoever comes behind waits too,
    /// also for a smaller share that would fit.
    line: Line<()>,
    /// Whoever holds an account's turn has its one answer's share, or is the one that waits for it. An entry stays:
    /// there is at most one for each account of the install.
    turns: Mutex<HashMap<String, Arc<Line<()>>>>,
}

/// Bytes under the ceiling. Dropping it frees them.
pub(super) struct Share {
    ceiling: Arc<Ceiling>,
    bytes: usize,
}

/// The one share of an account for the values of a request and then for its answer.
pub(super) struct AnswerShare {
    // Freed before the turn, so that the account's next request finds the bytes.
    share: Share,
    _turn: OwnedMutexGuard<()>,
}

impl Ceiling {
    pub(super) fn new(bytes: usize) -> Arc<Self> {
        Arc::new(Self {
            free: Mutex::new(bytes),
            freed: Notify::new(),
            line: Line::default(),
            turns: Mutex::default(),
        })
    }

    /// `None` at once if there are not so many bytes free. An answer that waits does not count: it holds nothing yet.
    pub(super) fn take(self: &Arc<Self>, bytes: usize) -> Option<Share> {
        let mut free = lock(&self.free);
        *free = free.checked_sub(bytes)?;
        Some(Share {
            ceiling: Arc::clone(self),
            bytes,
        })
    }

    /// The share for an answer and for values that take `hold`, in one step: two accounts that each had one of two shares
    /// could stop each other. Waits for the account's turn, and only then in the line of the install.
    pub(super) async fn answer(self: &Arc<Self>, account: &str, hold: usize) -> AnswerShare {
        let turn = Arc::clone(lock(&self.turns).entry(account.to_owned()).or_default());
        let turn = turn.lock_owned().await;
        let _first = self.line.lock().await;
        loop {
            if let Some(share) = self.take(MOST_ANSWER + hold) {
                return AnswerShare { share, _turn: turn };
            }
            // Only the first waits here, and a wake-up that comes before the wait is kept.
            self.freed.notified().await;
        }
    }

    fn give_back(&self, bytes: usize) {
        *lock(&self.free) += bytes;
        self.freed.notify_one();
    }
}

impl AnswerShare {
    /// The values are gone, and the answer is written and has this length.
    pub(super) fn shrink(&mut self, bytes: usize) {
        let share = &mut self.share;
        if let Some(rest) = share.bytes.checked_sub(bytes) {
            share.bytes = bytes;
            share.ceiling.give_back(rest);
        }
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        self.ceiling.give_back(self.bytes);
    }
}

fn lock<T>(shared: &Mutex<T>) -> MutexGuard<'_, T> {
    // Nothing can panic between two changes, so the numbers are right even then.
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}
