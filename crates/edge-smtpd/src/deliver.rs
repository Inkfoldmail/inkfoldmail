//! The store behind a session (card T12c4e; SCR-107, R5, R7, R8): it stages a message, checks it, seals it and hands it
//! over, and says `Stored` only when `edge-spool` did. One line is written for each message that gets no `250` from it.
//!
//! **Without the 5% of the spool for one network (B5.1): for test installs only. For disposable test keys only. Not
//! reviewed by a cryptographer.**

use std::future::{Future, ready};
use std::net::IpAddr;
use std::time::Duration;

use inkfold_classify::Reason;
use inkfold_envelope::{BUCKET_SIZES, smallest_bucket};
use inkfold_evp::LARGEST_MESSAGE;
use inkfold_obs::info;
use inkfold_pgp::smallest_body;
use tokio::time::{Instant, timeout_at};

use crate::authentication::{Authentication, Store, Stored};
use crate::check::{CheckSlot, NotAccepted, check};
use crate::envelope::Envelope;
use crate::handover::{Deadlines, HandedOver, Spool};
use crate::ports::Outcome;
use crate::record::{self, Delivered, Received, Sealing};
use crate::staging::{Budgets, NotStaged, Staging};

#[cfg(test)]
mod tests;

/// The wait to connect to `edge-spool`, and for it to take each whole frame. A starting value of the CTO's judgment.
const ROOM: Duration = Duration::from_secs(30);
/// For `Stored` behind `Commit` (SCR-107, R7). The wait for each answer of the staging is the same.
const ANSWER: Duration = Duration::from_mins(1);
/// From the end of the data to `Commit` (R7).
const COMMIT_WITHIN: Duration = Duration::from_mins(8);

/// What the process has once, for every message (card T12c5b makes it).
pub(crate) struct Edge<'a> {
    /// Its `spool` is the one socket of `edge-spool`, for the staging and for the hand-over.
    pub sealing: Sealing<'a>,
    pub budgets: &'a Budgets,
    pub slot: &'a CheckSlot,
    /// Of the classifier.
    pub points: fn(Reason) -> u32,
    /// Seconds since 1970.
    pub now: fn() -> u64,
}

impl Edge<'_> {
    fn spool(&self) -> Spool<'_> {
        Spool {
            path: self.sealing.spool.path,
            uid: self.sealing.spool.uid,
        }
    }
}

fn deadlines(commit_by: Option<Instant>) -> Deadlines {
    Deadlines {
        answer: ANSWER,
        room: ROOM,
        commit_by,
    }
}

/// The store of one session.
pub(crate) struct Deliver<'a>(pub &'a Edge<'a>);

impl<'a> Store for Deliver<'a> {
    type Message = Delivery<'a>;

    fn begin(
        &mut self,
        envelope: Envelope,
        peer: IpAddr,
    ) -> impl Future<Output = Delivery<'a>> + Send {
        ready(Delivery {
            edge: self.0,
            envelope,
            peer,
            state: State::Empty,
        })
    }
}

/// One message. Dropping it, or the future of one of its calls, closes the connections and wipes the staging key.
pub(crate) struct Delivery<'a> {
    edge: &'a Edge<'a>,
    envelope: Envelope,
    peer: IpAddr,
    state: State<'a>,
}

enum State<'a> {
    /// No byte yet, so no key.
    Empty,
    Staging(Box<Staging<'a>>),
    /// Nothing is left, and the line is written.
    Ended(Outcome),
}

/// The reply, and the constant name of its reason for the log.
type No = (Outcome, &'static str);

impl Stored for Delivery<'_> {
    async fn piece(&mut self, bytes: &[u8]) -> Option<Outcome> {
        if let State::Empty = self.state {
            let edge = self.edge;
            let deadlines = deadlines(None);
            match Staging::new(edge.spool(), edge.budgets, self.peer, deadlines) {
                Ok(staging) => self.state = State::Staging(Box::new(staging)),
                Err(why) => return Some(self.ended(not_staged(why))),
            }
        }
        match &mut self.state {
            State::Staging(staging) => match staging.piece(bytes).await {
                Ok(()) => None,
                Err(why) => Some(self.ended(not_staged(why))),
            },
            State::Ended(outcome) => Some(*outcome),
            State::Empty => None,
        }
    }

    async fn end(self, authentication: Authentication, end_of_data: Instant) -> Outcome {
        match self.run(authentication, end_of_data).await {
            Ok(()) => Outcome::Stored,
            Err((outcome, reason)) => {
                info!(
                    "message not stored",
                    reason = reason,
                    ms = end_of_data.elapsed().as_millis()
                );
                outcome
            }
        }
    }
}

impl Delivery<'_> {
    /// Staging ended before the end of the data, so there is no time since it to write.
    fn ended(&mut self, (outcome, reason): No) -> Outcome {
        info!("message not stored", reason = reason);
        self.state = State::Ended(outcome);
        outcome
    }

    /// Steps 3 to 11 of R5, in their order. `Ok` only for `HandedOver::Stored`.
    async fn run(self, authentication: Authentication, end_of_data: Instant) -> Result<(), No> {
        let edge = self.edge;
        let received_hour = hour((edge.now)(), end_of_data.elapsed());
        let staging = match self.state {
            State::Staging(staging) => staging,
            // Its line is written. The session does not come here.
            State::Ended(outcome) => return Err((outcome, "staging ended")),
            State::Empty => return Err(not_staged(NotStaged::Empty)),
        };
        let mut staged = staging.end().await.map_err(not_staged)?;
        if !fits(accounts(&self.envelope), staged.length()) {
            return Err((Outcome::NoRoom, "sealed size"));
        }
        let checking = check(
            edge.slot,
            &mut staged,
            &authentication,
            edge.points,
            end_of_data,
        );
        // Nothing is committed before the check ends, so this one future may be dropped.
        let checked = timeout_at(end_of_data + COMMIT_WITHIN, checking)
            .await
            .map_err(|_| (Outcome::Failed, "check time"))?
            .map_err(not_accepted)?;
        let received = Received {
            envelope: &self.envelope,
            authentication: &authentication,
            checked: &checked,
            peer: self.peer,
            received_hour,
        };
        let deadlines = deadlines(Some(end_of_data + COMMIT_WITHIN));
        match record::deliver(&edge.sealing, received, staged, deadlines).await {
            Delivered::HandedOver(HandedOver::Stored) => Ok(()),
            Delivered::HandedOver(HandedOver::NoRoom) => Err((Outcome::NoRoom, "spool: no room")),
            // No second hand-over: SCR-042 accepts the sender's second copy.
            Delivered::HandedOver(HandedOver::NotStored) => Err((Outcome::Failed, "not stored")),
            Delivered::HandedOver(HandedOver::MayBeStored) => {
                Err((Outcome::Failed, "may be stored"))
            }
            Delivered::NoKey => Err((Outcome::NoKey, "no key")),
            Delivered::Failed => Err((Outcome::Failed, "sealing failed")),
        }
    }
}

/// The hour of the edge's clock when the end of the data was read, `since` ago.
fn hour(now: u64, since: Duration) -> u32 {
    let then = now.saturating_sub(since.as_secs());
    u32::try_from(then / 3600).unwrap_or(u32::MAX)
}

fn not_staged(why: NotStaged) -> No {
    match why {
        NotStaged::Empty => (Outcome::Refused, "empty"),
        NotStaged::NoRoom => (Outcome::NoRoom, "staging: no room"),
        NotStaged::Failed => (Outcome::Failed, "staging failed"),
    }
}

fn not_accepted(why: NotAccepted) -> No {
    match why {
        NotAccepted::Limit => (Outcome::Refused, "limit"),
        NotAccepted::Unreadable => (Outcome::Refused, "unreadable"),
        NotAccepted::Attachment => (Outcome::Policy, "attachment"),
        NotAccepted::Score => (Outcome::Policy, "score"),
        NotAccepted::Ours(cause) => (Outcome::Failed, cause),
    }
}

/// The distinct accounts. `<Postmaster>` without one counts for none here, and is "no key" later.
fn accounts(envelope: &Envelope) -> usize {
    let mut found = Vec::new();
    for account in envelope.accounts.iter().flatten() {
        if !found.contains(account) {
            found.push(*account);
        }
    }
    found.len()
}

/// Step 3a: whether the bucket of a message of `length` bytes, once for each account, stays within the cap of B5.1. A
/// lower bound: the exact sum is that of `hand_over`.
fn fits(accounts: usize, length: u64) -> bool {
    let bucket = smallest_body(length)
        .and_then(smallest_bucket)
        .and_then(|bucket| BUCKET_SIZES.get(usize::from(bucket.number())));
    bucket.is_some_and(|&bucket| within_cap(accounts as u64 * bucket as u64))
}

fn within_cap(bytes: u64) -> bool {
    bytes <= LARGEST_MESSAGE
}
