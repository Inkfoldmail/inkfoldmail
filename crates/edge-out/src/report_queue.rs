//! Durable report steps at the outgoing queue seam (T24d2, SCR-198 §1).

use std::time::Duration;

use inkfold_mta::queue::{Fact, Queue, QueueStep, Report};
use inkfold_mta::store::{Error, Line};

/// What the handoff knows about one attempt on one reservation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Receipt {
    Stored,
    Retry,
    NameInUse,
    Ambiguous,
    Refused,
}

#[derive(Debug, PartialEq, Eq)]
enum Step {
    Reserved,
    Handoff(Receipt),
    Other(QueueStep),
}

#[derive(Debug, PartialEq, Eq)]
enum Failure {
    /// Drop the store and queue, reopen the store and replay the facts it reads.
    Reopen,
    /// The append wrote nothing. The caller owns T23d's existing end policy.
    JournalFull,
    /// The journal and this caller disagree. This queue cannot keep running.
    Journal,
}

/// Handle one report step, leaving waits and other steps to the caller.
/// `append` is the submission's `Store::append` and must return the synced line.
/// `handoff` can return `Stored` only for this attempt after durable intake.
fn dispatch(
    queue: &mut Queue,
    age: Duration,
    delivery_id: impl FnOnce() -> [u8; 16],
    append: impl FnOnce(&Line) -> Result<Line, Error>,
    handoff: impl FnOnce([u8; 16], &Report) -> Receipt,
) -> Result<Step, Failure> {
    match queue.step(age) {
        QueueStep::Reserve(report) => {
            persist(
                queue,
                append,
                Fact::Reserved {
                    id: delivery_id(),
                    report,
                },
            )?;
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
