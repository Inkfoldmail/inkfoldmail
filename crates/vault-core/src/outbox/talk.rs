//! The sender's conversation (card T25c2; SCR-005 section 3, SCR-126): what was heard and what time it is, to what to do
//! next. `row.rs` judges a row; this judges the conversation. No I/O: the caller passes `now`, seconds of a clock that
//! only goes up, and a deadline has passed at its own second.
//!
//! The caller calls [`Talk::store_heard`] and [`Talk::judged`] in the order in which the frames came.

use std::collections::BTreeMap;

use inkfold_wire::{AccountId, SubmissionId};

use super::row::{Reply, Status, Wait};

#[cfg(test)]
mod tests;

/// The vault waits for no answer longer than this.
const ANSWER: u64 = 120;
/// The bytes of one `SubmitPiece`.
const PIECE: u32 = 65_536;
/// B5.3: "backoff from 5 s, doubling to 10 minutes". No jitter.
const FIRST_BACKOFF: u64 = 5;
const LONGEST_BACKOFF: u64 = 600;

#[derive(PartialEq, Eq)]
#[cfg_attr(test, derive(Clone, Hash))]
enum Phase {
    /// The `Submit` went, and no `Send` in time was judged.
    Asked,
    /// Pieces go, and then the vault waits for the answer.
    Body,
    /// A `SubmitStop` is owed.
    Stop,
    /// The 120 s passed while the last piece was handed out. A `SubmitStop` is owed, unless that piece is written: then
    /// the body is whole, and there is nothing to stop.
    Stalled,
}

#[cfg_attr(test, derive(Clone, PartialEq, Eq, Hash))]
struct Open {
    account: AccountId,
    id: SubmissionId,
    ask: u64,
    /// `in_time` answered true for this `ask`. Without it no `Send` starts anything.
    marked: bool,
    /// The bytes not yet written.
    left: u32,
    /// When the wait for an answer ends.
    until: u64,
    phase: Phase,
}

/// What holds one submission back.
#[derive(Default)]
#[cfg_attr(test, derive(Clone, PartialEq, Eq, Hash))]
struct Held {
    /// The end of the wait that the edge named.
    named: u64,
    /// The end of the backoff.
    after: u64,
    /// The seconds of the last backoff, or 0.
    step: u64,
}

/// The sender's conversation: what is open on the link, and the waits. No `Debug`.
#[cfg_attr(test, derive(Clone, PartialEq, Eq, Hash))]
pub struct Talk {
    /// An `OutStore` of this link was handled.
    store: bool,
    /// The `ask` of the last `Submit`.
    asked: u64,
    /// The account of the last `Submit`.
    last: Option<AccountId>,
    /// What is open. It is always the last `Submit`.
    open: Option<Open>,
    /// What `next_do` gave and `wrote` has not heard of.
    handed: Option<Do>,
    held: BTreeMap<(AccountId, SubmissionId), Held>,
    accounts: BTreeMap<AccountId, u64>,
}

/// What to write next. No `Debug` (it has a size).
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Hash))]
pub enum Do {
    Stop,
    Piece { len: u32 },
}

impl Default for Talk {
    fn default() -> Self {
        Self::new()
    }
}

impl Talk {
    /// No link.
    pub fn new() -> Self {
        Self {
            store: false,
            asked: 0,
            last: None,
            open: None,
            handed: None,
            held: BTreeMap::new(),
            accounts: BTreeMap::new(),
        }
    }

    pub fn link_lost(&mut self) {
        self.store = false;
        self.open = None;
        self.handed = None;
    }

    /// An `OutStore` of this link was handled (the store is written).
    pub fn store_heard(&mut self) {
        self.store = true;
        // A new start of `edge-out`: what was under way is dropped on both sides, without a `SubmitStop`.
        self.open = None;
        self.handed = None;
        for held in self.held.values_mut() {
            held.after = 0;
        }
    }

    /// The end of the account's [`Wait::Account`], or 0. For `Gate::account_from`.
    pub fn account_from(&self, account: AccountId) -> u64 {
        self.accounts.get(&account).copied().unwrap_or(0)
    }

    /// A submission is open. For `Gate::open`.
    pub fn is_open(&mut self, now: u64) -> bool {
        self.settle(now);
        self.open.is_some()
    }

    /// An `OutStore` was handled, nothing is open, and no wait or backoff holds this one.
    pub fn may_go(&mut self, account: AccountId, id: SubmissionId, now: u64) -> bool {
        self.settle(now);
        self.store
            && self.open.is_none()
            && self.asked < u64::MAX
            && self
                .held
                .get(&(account, id))
                .is_none_or(|held| now >= held.named && now >= held.after)
    }

    /// A new `Submit`. Gives its `ask`: 1, 2, 3 and so on for the life of this value, never reset by a link. The
    /// same frame given to the link again keeps its `ask` and is not a second call.
    /// At `u64::MAX` it has been given out: from then on `may_go` is false until the process starts again.
    pub fn submitted(&mut self, account: AccountId, id: SubmissionId, size: u32, now: u64) -> u64 {
        // Not reached by a caller that asks `may_go`: nothing opens for a number that went before.
        let Some(ask) = self.asked.checked_add(1) else {
            self.open = None;
            self.handed = None;
            return self.asked;
        };
        self.asked = ask;
        self.last = Some(account);
        self.handed = None;
        self.open = Some(Open {
            account,
            id,
            ask,
            marked: false,
            left: size,
            until: now.saturating_add(ANSWER),
            phase: Phase::Asked,
        });
        ask
    }

    /// Asked before the row is judged: is a `Send` for this account and id, with this `ask`, in time? A yes marks the
    /// open submission, and only a marked one is moved by the `judged` that follows. A mark is of an `ask` and of a
    /// link with its `OutStore`: it ends with the submission it is on.
    pub fn in_time(&mut self, account: AccountId, id: SubmissionId, ask: u64, now: u64) -> bool {
        self.settle(now);
        if !self.store {
            return false;
        }
        let named = self.open.as_mut().filter(|open| {
            open.phase == Phase::Asked && (open.account, open.id, open.ask) == (account, id, ask)
        });
        named.map(|open| open.marked = true).is_some()
    }

    /// What `row::hear` answered for this status, after the commit of the row.
    pub fn judged(
        &mut self,
        account: AccountId,
        id: SubmissionId,
        status: Status,
        reply: Option<Reply>,
        wait: Option<Wait>,
        now: u64,
    ) {
        self.settle(now);
        // Read before the status drops what held this submission.
        let earlier = self.held.get(&(account, id)).map_or(0, |held| held.named);
        let named = self
            .open
            .as_mut()
            .filter(|open| (open.account, open.id) == (account, id));
        if let Status::Send { in_time } = status {
            if let Some(open) =
                named.filter(|open| in_time && open.marked && open.phase == Phase::Asked)
            {
                match reply {
                    Some(Reply::Pieces) => {
                        // The wait for the `Send` is over: the body has its own 120 s.
                        open.phase = Phase::Body;
                        open.until = now.saturating_add(ANSWER);
                    }
                    Some(Reply::SubmitStop) => open.phase = Phase::Stop,
                    _ => {}
                }
            }
        } else {
            if let Some(open) = named {
                match open.phase {
                    Phase::Body if open.left > 0 => open.phase = Phase::Stop,
                    Phase::Stop => {}
                    Phase::Stalled => open.phase = Phase::Stop,
                    _ => self.open = None,
                }
            }
            // An answer: the backoff starts again, and an older wait of the edge is over.
            self.held.remove(&(account, id));
        }
        let until = match wait {
            Some(Wait::Account(until)) => {
                let end = self.accounts.entry(account).or_default();
                *end = (*end).max(until);
                until
            }
            Some(Wait::Submission(until)) => until,
            None => return,
        };
        // A shorter wait cuts no longer one, of the account or of this submission. An end that only another submission
        // heard holds this one through `account_from` alone.
        self.held.entry((account, id)).or_default().named = earlier.max(until);
    }

    /// The next frame of the conversation, if any. The same answer until `wrote`, or until the time or a status makes a
    /// `Stop` owed. **`wrote` is for the `Do` given last,** so this is not asked from the moment a frame is handed to the
    /// link until the link says that it is written: a frame is given up before its write begins, or written.
    pub fn next_do(&mut self, now: u64) -> Option<Do> {
        self.settle(now);
        self.handed = self.open.as_ref().and_then(|open| match open.phase {
            Phase::Body if open.left > 0 => Some(Do::Piece {
                len: open.left.min(PIECE),
            }),
            Phase::Stop | Phase::Stalled => Some(Do::Stop),
            _ => None,
        });
        self.handed
    }

    /// The last `Do` was written whole and flushed (the link's `written`).
    pub fn wrote(&mut self, now: u64) {
        self.settle(now);
        // By what was handed out: a `Stop` that became due while a piece was written is still owed. `handed` is of the
        // submission that is open, because all that replaces it clears `handed`.
        match (self.handed.take(), self.open.as_mut()) {
            (Some(Do::Piece { len }), Some(open)) => {
                open.left = open.left.saturating_sub(len);
                open.until = now.saturating_add(ANSWER);
                // A late last piece: the body is whole all the same.
                if open.phase == Phase::Stalled && open.left == 0 {
                    open.phase = Phase::Body;
                }
            }
            (Some(Do::Stop), Some(open)) => {
                let stalled =
                    (open.phase == Phase::Stalled).then_some(((open.account, open.id), open.until));
                self.open = None;
                if let Some((key, until)) = stalled {
                    self.back_off(key, until);
                }
            }
            _ => {}
        }
    }

    /// A piece of the open body could not be read.
    pub fn read_failed(&mut self, now: u64) {
        self.settle(now);
        let body = self.open.as_mut();
        if let Some(open) = body.filter(|open| open.phase == Phase::Body && open.left > 0) {
            open.phase = Phase::Stop;
            let key = (open.account, open.id);
            self.back_off(key, now);
        }
    }

    /// The account of the last `Submit`, for `row::next`.
    pub fn last(&self) -> Option<AccountId> {
        self.last
    }

    /// What `due` gave for this account. The waits of its other submissions are dropped.
    pub fn keep_only(&mut self, account: AccountId, waiting: &[SubmissionId]) {
        self.held
            .retain(|(of, id), _| *of != account || waiting.contains(id));
    }

    /// The next time at which something changes without news.
    pub fn wake_at(&mut self, now: u64) -> Option<u64> {
        self.settle(now);
        let open = self
            .open
            .as_ref()
            .filter(|open| matches!(open.phase, Phase::Asked | Phase::Body));
        self.held
            .values()
            .flat_map(|held| [held.named, held.after])
            .chain(self.accounts.values().copied())
            .chain(open.map(|open| open.until))
            .filter(|&time| time > now)
            .min()
    }

    /// Ends the open wait if its time has passed. Every method that takes `now` comes here first, so that no answer
    /// depends on which of them the caller called.
    fn settle(&mut self, now: u64) {
        let Some(open) = self.open.as_mut() else {
            return;
        };
        if !matches!(open.phase, Phase::Asked | Phase::Body) || now < open.until {
            return;
        }
        let (key, until) = ((open.account, open.id), open.until);
        if open.phase == Phase::Body && open.left > 0 {
            // With the last piece out, the backoff waits until it is known whether that piece is written.
            if matches!(self.handed, Some(Do::Piece { len }) if len == open.left) {
                open.phase = Phase::Stalled;
                return;
            }
            open.phase = Phase::Stop;
        } else {
            self.open = None;
        }
        // From the deadline, and not from when it was noticed.
        self.back_off(key, until);
    }

    fn back_off(&mut self, key: (AccountId, SubmissionId), from: u64) {
        let held = self.held.entry(key).or_default();
        held.step = (held.step * 2).clamp(FIRST_BACKOFF, LONGEST_BACKOFF);
        held.after = from.saturating_add(held.step);
    }
}
