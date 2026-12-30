//! The four places of an edge key, and the thread on which the store is called.

use std::io::{self, Read};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;

use inkfold_evp::{Deliver, IN_FLIGHT, Key};
use tokio::sync::watch;

use crate::body::Body;
use crate::{Checked, Parts};

/// The call into the store. It blocks. The one product implementation is card T17a's.
pub trait Take: Send + Sync + 'static {
    /// `body` is `seipd`. It ends only after the whole record has arrived, and gives an error if that never happens.
    ///
    /// **`take` may return [`Outcome::Stored`] without reading `body` to its end only for an id that is durably known.**
    /// It is believed, also when the record never arrives whole, and the edge then deletes its copy.
    fn take(&self, record: &Checked, pkesk: &[u8], envelope: &[u8], body: &mut dyn Read)
    -> Outcome;
}

/// What became of a record. No `match` on it has a wildcard, so that a new one is decided everywhere.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum Outcome {
    /// The commit is durable, now or since an earlier delivery. **The only one that may lead to an `Ack`,** and only
    /// once the record has arrived whole on the link that gets it.
    Stored,
    Refused(Why),
    NotMigrated,
}

/// The codes of a `Nack` (SCR-085, decision 2). None of them allows the edge to delete a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum Why {
    VaultFull,
    MailboxFull,
    NoSuchAccount,
    NotReady,
    TryAgain,
    BadRecord,
    Failure,
}

impl Why {
    /// 0 is never sent, so that a forgotten value shows.
    #[must_use]
    pub const fn code(self) -> u16 {
        match self {
            Self::VaultFull => 1,
            Self::MailboxFull => 2,
            Self::NoSuchAccount => 3,
            Self::NotReady => 4,
            Self::TryAgain => 5,
            Self::BadRecord => 6,
            Self::Failure => 7,
        }
    }
}

type Job = Box<dyn FnOnce() + Send>;
type Places = Vec<(Key, watch::Receiver<Option<Outcome>>)>;

/// The records in work of one pinned edge key, at most [`IN_FLIGHT`]. **One for each key, and it outlives the links.**
pub struct Work {
    /// Never longer than [`IN_FLIGHT`]. Copies are not listed: each holds a receiver of its own.
    places: Mutex<Places>,
    /// Runs the job on a new thread. A value, because no test can make the system refuse a thread.
    spawn: fn(Job) -> io::Result<()>,
}

impl Default for Work {
    fn default() -> Self {
        Self {
            places: Mutex::default(),
            spawn: on_a_thread,
        }
    }
}

fn on_a_thread(job: Job) -> io::Result<()> {
    // Not `spawn_blocking`: it panics when there is no thread, the end of the runtime waits for it, and commits that
    // hang would take the threads of the HTTP server.
    thread::Builder::new().spawn(job).map(|_| ())
}

/// A record that is in work.
#[must_use]
pub struct Begun {
    /// Takes the pieces. `None` for a copy of a record in work: its pieces are dropped.
    pub parts: Option<Parts>,
    pub ending: Ending,
}

/// Where the outcome of a record arrives. Dropping it changes nothing for the record.
pub struct Ending {
    outcome: watch::Receiver<Option<Outcome>>,
    copy: bool,
}

impl Ending {
    /// Waits until the record is no longer in work. It may be dropped and called again. [`Outcome::Stored`] can come
    /// before the last byte of this delivery, which must have arrived before an `Ack` goes out.
    pub async fn outcome(&mut self) -> Outcome {
        let ended = self.outcome.wait_for(Option::is_some).await;
        let first = ended.ok().and_then(|outcome| *outcome);
        let first = first.unwrap_or(Outcome::Refused(Why::TryAgain));
        if !self.copy {
            return first;
        }
        match first {
            Outcome::Stored => Outcome::Stored,
            Outcome::Refused(_) | Outcome::NotMigrated => Outcome::Refused(Why::TryAgain),
        }
    }
}

impl Work {
    /// Checks a `Deliver` and gives it a place. `over_limits` is the mark that came with the frame.
    ///
    /// # Errors
    ///
    /// The record is refused now and takes no place; its pieces are to be dropped. [`Why::BadRecord`] from
    /// [`Checked::new`], or [`Why::TryAgain`] if all places are taken.
    pub fn begin<T: Take>(
        self: &Arc<Self>,
        take: &Arc<T>,
        deliver: &Deliver<'_>,
        over_limits: bool,
    ) -> Result<Begun, Why> {
        let record = Checked::new(deliver, over_limits)?;
        let key = Key {
            delivery_id: record.delivery_id(),
            account: record.account(),
        };
        let mut places = self.places();
        if let Some((_, outcome)) = places.iter().find(|(taken, _)| *taken == key) {
            let ending = Ending {
                outcome: outcome.clone(),
                copy: true,
            };
            return Ok(Begun {
                parts: None,
                ending,
            });
        }
        if places.len() >= IN_FLIGHT {
            return Err(Why::TryAgain);
        }
        let (ended, outcome) = watch::channel(None);
        places.push((key, outcome.clone()));
        drop(places);
        let place = Place {
            work: Arc::clone(self),
            key,
            outcome: Outcome::Refused(Why::TryAgain),
            ended,
        };
        let take: Arc<dyn Take> = Arc::<T>::clone(take);
        Ok(Begun {
            parts: Some(Parts::new(take, record, deliver.lens, place)),
            ending: Ending {
                outcome,
                copy: false,
            },
        })
    }

    /// How many of the [`IN_FLIGHT`] places are taken now, those of ended links included.
    #[must_use]
    pub fn taken(&self) -> usize {
        self.places().len()
    }

    fn places(&self) -> MutexGuard<'_, Places> {
        // Nothing panics while it holds the lock.
        self.places.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// One of the four places. Dropping it gives it back, and then tells the outcome to all who wait.
pub(crate) struct Place {
    work: Arc<Work>,
    key: Key,
    /// `TryAgain` until a call has returned.
    outcome: Outcome,
    ended: watch::Sender<Option<Outcome>>,
}

impl Place {
    /// Takes the whole value: a closure that only sets the field would leave the place behind.
    fn end(mut self, outcome: Outcome) {
        self.outcome = outcome;
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.work.places().retain(|(key, _)| *key != self.key);
        self.ended.send_replace(Some(self.outcome));
    }
}

/// A call into the store that has not begun.
pub(crate) struct Call {
    pub(crate) take: Arc<dyn Take>,
    pub(crate) record: Checked,
    pub(crate) place: Place,
}

impl Call {
    /// Begins the call on a thread of its own, which has the place until the call has returned. `head` is `pkesk`, which
    /// has the length `pkesk`, and `envelope`.
    pub(crate) fn start(self, head: Vec<u8>, pkesk: usize, mut body: Body) -> io::Result<()> {
        let Self {
            take,
            record,
            place,
        } = self;
        let spawn = place.work.spawn;
        spawn(Box::new(move || {
            // The memory of the record goes before its place does.
            let call = move || {
                let (pkesk, envelope) = head.split_at(pkesk);
                let outcome = take.take(&record, pkesk, envelope, &mut body);
                // The store saw the error and never the last byte, so "stored" is wrong here, and would lose the mail.
                if body.lost && outcome == Outcome::Stored {
                    return Outcome::Refused(Why::TryAgain);
                }
                outcome
            };
            let outcome = catch_unwind(AssertUnwindSafe(call));
            place.end(outcome.unwrap_or(Outcome::Refused(Why::Failure)));
        }))
    }
}

#[cfg(test)]
mod tests;
