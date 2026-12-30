//! The row of a submission (SCR-005, sections 6 to 8): a row and what was heard, to a new row and what to send. No I/O
//! and no clock: the caller passes `now` in whole seconds since 1970.
//!
//! **The caller reads the row first and the store after it.** They are in two databases without a common transaction, and
//! the store's `seq` only goes up. In the other order a row can name a store that is newer than the one it is compared
//! with, and it becomes [`State::Unknown`] for nothing.

use inkfold_wire::{AccountId, SubmissionId};

#[cfg(test)]
mod tests;

/// 21 days: by then the key of a submission has ended, because it was issued before the message was made.
const UNRESOLVED_AFTER: u64 = 1_814_400;
/// The seconds of a `Later` or a `NotYet` are taken as no fewer and no more than these.
const SHORTEST_WAIT: u64 = 5;
const LONGEST_WAIT: u64 = 86_400;

/// Why a submission is [`State::Failed`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Failure {
    /// No edge ever had it, so sending it again is safe.
    KeyExpired,
    Refused,
    Undelivered,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum State {
    Held,
    Queued,
    /// The edge may have it, and without its blob the edge has it.
    Sending,
    /// Nobody knows whether it went out. The vault never sends it again.
    Unknown {
        /// Only its 21 days are over, and the edge never confirmed it: the vault goes on asking, and hears every answer.
        /// Otherwise only `Delivered` and `Undelivered` change it. **It has to be stored:** a row that forgot a `Lost`
        /// would believe a later `KeyExpired`, and the member would be told that sending again is safe.
        asks: bool,
    },
    Delivered,
    Failed(Failure),
    Canceled,
}

/// What the rules need of a row of `submission`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Row {
    pub state: State,
    /// Whether it still has its sealed bytes. When this goes from true to false, the transaction that writes the row also
    /// gives up the blob and its charge.
    pub blob: bool,
    /// `edge_store`: the [`Store::seq`] that was current when `sending` was set.
    pub store: Option<u64>,
    pub created: u64,
    pub hold_until: Option<u64>,
}

/// The edge's store as the vault knows it.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Store {
    pub seq: u64,
    pub name: [u8; 16],
    /// The highest number heard of it.
    pub accepted: u64,
    /// It came back with a lower number. This stays until another store appears, so the caller has to keep it.
    pub went_back: bool,
}

/// What an `OutStore` says about the edge's store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Named {
    /// The vault knew none.
    First,
    Same,
    /// The journal is gone. The transaction that writes the store deletes every submission key that the vault had, and the
    /// operator is told.
    Another,
    /// The disk was put back to an older copy. The operator is told, and nothing is sent.
    WentBack,
}

/// An `OutStatus`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Status {
    Send {
        /// It answers the last `Submit`, within its 120 s, and no pieces went for that one yet.
        in_time: bool,
    },
    Later(u64),
    NotYet(u64),
    /// The caller also passes the number to [`Store::accepted`], whatever the row is.
    Accepted(u64),
    Delivered,
    Undelivered,
    KeyExpired,
    Lost,
    /// Any of the codes 16 to 31.
    Refused,
}

/// What to send. **Only after the commit of the row.**
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Reply {
    Pieces,
    SubmitStop,
    OutDone,
}

/// Until when to wait. **[`Row::begin`] knows the wait of the account only,** and only for a row that is not `sending` yet.
/// To a row that is `sending` or still asks it says yes at once. So the caller (card T25c) keeps the wait of the row that
/// heard this, and its backoff after no answer, or it sends a `Submit` each time round.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wait {
    /// This submission, by the caller; and every one of its account that is not `sending` yet, by [`Gate::account_from`].
    Account(u64),
    /// This submission only.
    Submission(u64),
}

/// What the operator is told.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tell {
    /// The edge reports a submission that the vault does not have. It is also counted.
    NoSuchRow,
    /// The edge had confirmed the submission, and now says that it never took it.
    Contradiction,
}

/// What follows from an [`Status`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Heard {
    /// The row to write, if there is one. It may be unchanged.
    pub row: Option<Row>,
    pub reply: Option<Reply>,
    pub wait: Option<Wait>,
    pub tell: Option<Tell>,
}

/// What stands between a submission and its `Submit`.
#[derive(Clone, Copy)]
pub struct Gate<'a> {
    /// The current store, also while no link is up. `None` only if no edge ever named one.
    pub store: Option<&'a Store>,
    /// A link is up, and an `OutStore` was heard on it.
    pub link: bool,
    /// The account is `active`.
    pub active: bool,
    /// The end of the account's [`Wait::Account`], or 0.
    pub account_from: u64,
    /// Another submission is open on the link.
    pub open: bool,
    /// When the key of the submission ends. `None` if the vault keeps no such key, which counts as ended.
    pub key_end: Option<u64>,
}

/// A submission that may go now.
#[derive(Clone, Copy)]
pub struct Due {
    pub account: AccountId,
    pub id: SubmissionId,
    pub row: Row,
}

impl Store {
    /// What an `OutStore` makes of the store. Only the name of the current store is compared: one that was current earlier
    /// is another store.
    pub fn named(before: Option<&Self>, name: [u8; 16], accepted: u64) -> (Self, Named) {
        let new = |seq| Self {
            seq,
            name,
            accepted,
            went_back: false,
        };
        match before {
            None => (new(1), Named::First),
            Some(store) if store.name != name => (new(store.seq.saturating_add(1)), Named::Another),
            Some(store) => {
                let went_back = store.went_back || accepted < store.accepted;
                let now = Self {
                    went_back,
                    ..store.accepted(accepted)
                };
                (
                    now,
                    if went_back {
                        Named::WentBack
                    } else {
                        Named::Same
                    },
                )
            }
        }
    }

    /// The store after an `Accepted`. A lower number is an ordinary repeat.
    pub fn accepted(self, number: u64) -> Self {
        Self {
            accepted: self.accepted.max(number),
            ..self
        }
    }
}

impl Row {
    /// The row as it stands now: a hold may have passed, and a `sending` one may be unresolved. This is asked of each row
    /// each time, and every other function here asks it first.
    pub fn at(self, now: u64, store: Option<&Store>) -> Self {
        match self.state {
            State::Held if self.hold_until.is_none_or(|until| until <= now) => Self {
                state: State::Queued,
                ..self
            },
            State::Sending if !self.is_of(store) => self.unknown(false),
            State::Sending if now.saturating_sub(self.created) >= UNRESOLVED_AFTER => {
                self.unknown(self.blob)
            }
            _ => self,
        }
    }

    /// The step to `sending`, and the question for one that is `sending` or still asks. True if its `Submit` goes out,
    /// after the commit of the row.
    pub fn begin(self, now: u64, gate: &Gate<'_>) -> (Self, bool) {
        let row = self.at(now, gate.store);
        let Some(store) = gate.store.filter(|store| gate.link && !store.went_back) else {
            return (row, false);
        };
        if !gate.active || gate.open {
            return (row, false);
        }
        match row.state {
            State::Queued if now < gate.account_from => (row, false),
            State::Queued if gate.key_end.is_none_or(|end| end <= now) => {
                (row.ended(State::Failed(Failure::KeyExpired)), false)
            }
            State::Queued => {
                let sending = Self {
                    state: State::Sending,
                    store: Some(store.seq),
                    ..row
                };
                (sending, true)
            }
            // Without its blob the edge has it, and reports by itself.
            State::Sending => (row, row.blob),
            State::Unknown { asks } => (row, asks && row.is_of(gate.store)),
            _ => (row, false),
        }
    }

    /// The member's cancel. `None` is `cannotUnsend`.
    pub fn cancel(self) -> Option<Self> {
        match self.state {
            State::Held | State::Queued => Some(self.ended(State::Canceled)),
            State::Canceled => Some(self),
            _ => None,
        }
    }

    /// Whether it was relayed to the current store, and that one did not go back.
    fn is_of(&self, store: Option<&Store>) -> bool {
        store.is_some_and(|store| !store.went_back && self.store == Some(store.seq))
    }

    fn unknown(self, asks: bool) -> Self {
        self.ended(State::Unknown { asks })
    }

    /// In a state that has no blob.
    fn ended(self, state: State) -> Self {
        Self {
            state,
            blob: false,
            ..self
        }
    }

    /// When it was ready to go. A hold that was over when the submission was made is none.
    fn ready(&self) -> u64 {
        self.hold_until.unwrap_or_default().max(self.created)
    }
}

/// What a status changes. `row` is the row of the submission that it names, under the account that it names.
pub fn hear(row: Option<Row>, status: Status, now: u64, store: &Store) -> Heard {
    let Some(row) = row.map(|row| row.at(now, Some(store))) else {
        return hear_without_row(status);
    };
    let mut heard = Heard {
        row: Some(row),
        ..Heard::default()
    };
    let open = match row.state {
        // Only after the vault's disk was put back, and the vault does not send then (card T25d).
        State::Held | State::Queued => return heard,
        State::Sending | State::Unknown { .. } => true,
        State::Delivered | State::Failed(_) | State::Canceled => false,
    };
    // First of all: whose store? A row that does not ask any more is as one of another store.
    let counts = row.is_of(Some(store)) && row.state != State::Unknown { asks: false };
    let until = |seconds: u64| now.saturating_add(seconds.clamp(SHORTEST_WAIT, LONGEST_WAIT));
    match status {
        Status::Delivered | Status::Undelivered => {
            if open {
                heard.row = Some(row.ended(if status == Status::Delivered {
                    State::Delivered
                } else {
                    State::Failed(Failure::Undelivered)
                }));
            }
            heard.reply = Some(Reply::OutDone);
        }
        Status::Lost => {
            if open && counts {
                heard.row = Some(row.unknown(false));
            }
            heard.reply = Some(Reply::OutDone);
        }
        Status::Send { in_time } if counts && in_time => {
            let pieces = row.state == State::Sending && row.blob;
            heard.reply = Some(if pieces {
                Reply::Pieces
            } else {
                Reply::SubmitStop
            });
        }
        Status::Later(seconds) if counts && open => {
            heard.wait = Some(Wait::Account(until(seconds)));
        }
        Status::NotYet(seconds) if counts && open => {
            heard.wait = Some(Wait::Submission(until(seconds)));
        }
        Status::Accepted(_) if counts && open => {
            heard.row = Some(match row.state {
                State::Unknown { .. } => row.unknown(false),
                _ => Row { blob: false, ..row },
            });
        }
        Status::KeyExpired | Status::Refused if counts && open => {
            if row.state == State::Sending && !row.blob {
                heard.row = Some(row.unknown(false));
                heard.tell = Some(Tell::Contradiction);
            } else {
                heard.row = Some(row.ended(State::Failed(if status == Status::Refused {
                    Failure::Refused
                } else {
                    Failure::KeyExpired
                })));
            }
        }
        _ => {}
    }
    heard
}

/// The vault's disk was lost or put back. A final status is confirmed all the same, or its journal never leaves the edge.
fn hear_without_row(status: Status) -> Heard {
    let (reply, tell) = match status {
        Status::Send { in_time: true } => (Some(Reply::SubmitStop), None),
        Status::Accepted(_) => (None, Some(Tell::NoSuchRow)),
        Status::Delivered | Status::Undelivered | Status::Lost => {
            (Some(Reply::OutDone), Some(Tell::NoSuchRow))
        }
        _ => (None, None),
    };
    Heard {
        reply,
        tell,
        ..Heard::default()
    }
}

/// Which submission goes next: the accounts take turns in the order of their ids, behind the one that was `last`. Within an
/// account the oldest hold time goes first, then the oldest `created`.
///
/// `due` has only submissions that [`Row::begin`] lets go now and whose own [`Wait`] and backoff are over, which `begin`
/// does not check. One that cannot go would hold up its account and all others.
pub fn next(due: impl IntoIterator<Item = Due>, last: Option<AccountId>) -> Option<Due> {
    due.into_iter().min_by_key(|due| {
        let had_its_turn = Some(due.account) <= last;
        let row = &due.row;
        (had_its_turn, due.account, row.ready(), row.created, due.id)
    })
}
