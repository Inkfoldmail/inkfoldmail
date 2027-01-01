//! Durable report steps at the outgoing queue seam (T24d2 and T24d3, SCR-198).

use std::time::Duration;

use inkfold_mta::queue::{Fact, Queue, QueueStep, Report};
use inkfold_mta::store::{Error, Id, Line, Store};

/// What the handoff knows about one attempt on one reservation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Receipt {
    Stored,
    Retry,
    NameInUse,
    Ambiguous,
    Refused,
}

#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) enum Step {
    Reserved,
    Handoff(Receipt),
    Other(QueueStep),
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    /// No fresh id is available. No report fact has been written.
    NoDeliveryId,
    /// Drop the store and queue, reopen the store and replay the facts it reads.
    Reopen,
    /// The append wrote nothing. The caller owns T23d's existing end policy.
    JournalFull,
    /// The journal and this caller disagree. This queue cannot keep running.
    Journal,
}

/// Handle one report step for the current submission. The caller owns this submission's queue.
/// `handoff` can return `Stored` only for this attempt, after durable intake for its full journal identity.
/// This blocks while appending to the store. The scheduler handles the returned step or failure
/// before calling again.
pub(crate) fn dispatch_for(
    store: &Store,
    submission: &Id,
    queue: &mut Queue,
    age: Duration,
    delivery_id: impl FnOnce() -> Option<[u8; 16]>,
    handoff: impl FnOnce(&Id, [u8; 16], &Report) -> Receipt,
) -> Result<Step, Failure> {
    dispatch_by(
        queue,
        age,
        delivery_id,
        |line| store.append(submission, line),
        |id, report| handoff(submission, id, report),
    )
}

#[cfg(test)]
fn dispatch(
    queue: &mut Queue,
    age: Duration,
    delivery_id: impl FnOnce() -> [u8; 16],
    append: impl FnOnce(&Line) -> Result<Line, Error>,
    handoff: impl FnOnce([u8; 16], &Report) -> Receipt,
) -> Result<Step, Failure> {
    dispatch_by(queue, age, || Some(delivery_id()), append, handoff)
}

fn dispatch_by(
    queue: &mut Queue,
    age: Duration,
    delivery_id: impl FnOnce() -> Option<[u8; 16]>,
    append: impl FnOnce(&Line) -> Result<Line, Error>,
    handoff: impl FnOnce([u8; 16], &Report) -> Receipt,
) -> Result<Step, Failure> {
    match queue.step(age) {
        QueueStep::Reserve(report) => {
            let id = delivery_id().ok_or(Failure::NoDeliveryId)?;
            persist(queue, append, Fact::Reserved { id, report })?;
            Ok(Step::Reserved)
        }
        QueueStep::Report { id, report } => {
            let receipt = handoff(id, &report);
            if receipt == Receipt::Stored {
                persist(queue, append, Fact::Stored(id))?;
            }
            Ok(Step::Handoff(receipt))
        }
        other => Ok(Step::Other(other)),
    }
}

fn persist(
    queue: &mut Queue,
    append: impl FnOnce(&Line) -> Result<Line, Error>,
    fact: Fact,
) -> Result<(), Failure> {
    match append(&Line::Fact(fact)) {
        Ok(Line::Fact(synced)) => queue.apply(&synced).map_err(|_| Failure::Journal),
        Ok(_) | Err(Error::BadLine | Error::NotFound) => Err(Failure::Journal),
        Err(Error::JournalFull) => Err(Failure::JournalFull),
        Err(_) => Err(Failure::Reopen),
    }
}

#[cfg(test)]
mod tests;
