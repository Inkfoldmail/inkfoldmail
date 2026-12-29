//! When to send, wait and send again (spec B5.3, "Semantics"). No I/O and no clock: the caller passes
//! the time in, as a `Duration` since a start of its choice.

use alloc::vec::Vec;
use core::time::Duration;

/// Spec B5.3: "at most 4 frames in flight".
pub const IN_FLIGHT: usize = 4;

/// Spec B5.3: "backoff from 5 s, doubling to 10 minutes".
const FIRST_WAIT: Duration = Duration::from_secs(5);
const LONGEST_WAIT: Duration = Duration::from_secs(600);

/// The wait after failed attempts: 5 s, doubling, at most 10 minutes. For the side that opens the link:
/// a new one has no failure yet, so the first attempt is made at once.
#[derive(Clone, Copy, Default)]
pub struct Backoff {
    wait: Duration,
}

impl Backoff {
    /// How long to wait before the next attempt, counted from the last failure.
    #[must_use]
    pub fn wait(&self) -> Duration {
        self.wait
    }

    /// An attempt failed, or a link that was up is lost.
    pub fn failed(&mut self) {
        self.wait = self.wait.saturating_mul(2).clamp(FIRST_WAIT, LONGEST_WAIT);
    }

    /// The link is up, which means after `Welcome`: a TCP or TLS connection alone does not count.
    pub fn succeeded(&mut self) {
        *self = Self::default();
    }
}

/// Names one record on the link. It has no `Debug`, so that an id cannot reach a log by accident (INV-7).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key {
    pub delivery_id: [u8; 16],
    pub account: [u8; 16],
}

/// What became of an offered record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum Offer {
    /// It waits to be sent.
    Held,
    /// It was there already; nothing changed.
    AlreadyHeld,
    /// There is no room; nothing changed. Offer it again later.
    Full,
}

/// What an `Ack` or a `Nack` meant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum Answer {
    /// The vault has the record, and it has left the window. Only this allows its file to be deleted.
    Delivered,
    /// The vault refused the record for now, and it waits again.
    WaitsAgain,
    /// The record was not in flight; nothing changed. Count it, and never delete a file for it.
    NotInFlight,
}

enum State {
    /// It may go from this time on.
    Waiting(Duration),
    InFlight,
}

struct Record {
    key: Key,
    state: State,
    refusals: Backoff,
}

/// The records that wait for delivery, at most [`IN_FLIGHT`] of them sent and not yet answered.
///
/// No timer ends the wait for an `Ack`: during a migration the vault withholds it on purpose.
pub struct Window {
    /// In the order of the offers. shortcut: every call walks it, use a map if a capacity in the
    /// thousands shows up in a profile.
    records: Vec<Record>,
    capacity: usize,
    link_is_up: bool,
    now: Duration,
}

impl Window {
    /// An empty window for at most `capacity` records. The link is down.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            records: Vec::new(),
            capacity,
            link_is_up: false,
            now: Duration::ZERO,
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Asks to hold a record. `Full` also stands for a system without memory for one more.
    pub fn offer(&mut self, key: Key) -> Offer {
        if self.records.iter().any(|record| record.key == key) {
            return Offer::AlreadyHeld;
        }
        // One place at a time, so that the memory never grows past the capacity.
        if self.records.len() >= self.capacity || self.records.try_reserve_exact(1).is_err() {
            return Offer::Full;
        }
        let state = State::Waiting(Duration::ZERO);
        self.records.push(Record {
            key,
            state,
            refusals: Backoff::default(),
        });
        Offer::Held
    }

    /// The link is up, which means after `Welcome`.
    pub fn link_up(&mut self) {
        self.link_is_up = true;
    }

    /// The link is lost: what was in flight waits again, and may go as soon as the link is up.
    pub fn link_down(&mut self) {
        self.link_is_up = false;
        for record in &mut self.records {
            if matches!(record.state, State::InFlight) {
                record.state = State::Waiting(Duration::ZERO);
            }
        }
    }

    /// The oldest offered record that may go now. It is in flight from here on, so send it. Call again
    /// until there is none.
    #[must_use]
    pub fn send(&mut self, now: Duration) -> Option<Key> {
        let now = self.advance(now);
        if !self.may_send() {
            return None;
        }
        let may_go =
            |record: &&mut Record| matches!(record.state, State::Waiting(from) if from <= now);
        let record = self.records.iter_mut().find(may_go)?;
        record.state = State::InFlight;
        Some(record.key)
    }

    /// When to call [`send`](Self::send) again: the earliest time at which a waiting record may go, `now`
    /// if one may go already. None if no passing of time lets one go: nothing waits, the link is down, or
    /// [`IN_FLIGHT`] records are unanswered. Ask again after every event.
    #[must_use]
    pub fn next_send(&mut self, now: Duration) -> Option<Duration> {
        let now = self.advance(now);
        if !self.may_send() {
            return None;
        }
        let waiting = self.records.iter().filter_map(|record| match record.state {
            State::Waiting(from) => Some(from),
            State::InFlight => None,
        });
        waiting.min().map(|from| from.max(now))
    }

    /// The vault says that it has the record.
    pub fn ack(&mut self, key: Key) -> Answer {
        let Some(index) = self.in_flight(key) else {
            return Answer::NotInFlight;
        };
        self.records.remove(index);
        Answer::Delivered
    }

    /// The vault refuses the record for now. It waits for `retry_after_s` or for its own backoff, one step
    /// for each `Nack`, whichever is longer.
    pub fn nack(&mut self, key: Key, retry_after_s: u32, now: Duration) -> Answer {
        let now = self.advance(now);
        let Some(record) = self
            .in_flight(key)
            .and_then(|index| self.records.get_mut(index))
        else {
            return Answer::NotInFlight;
        };
        record.refusals.failed();
        let wait = record
            .refusals
            .wait()
            .max(Duration::from_secs(retry_after_s.into()));
        record.state = State::Waiting(now.saturating_add(wait));
        Answer::WaitsAgain
    }

    /// Where the record is, if it is in flight.
    fn in_flight(&self, key: Key) -> Option<usize> {
        self.records
            .iter()
            .position(|record| record.key == key && matches!(record.state, State::InFlight))
    }

    fn may_send(&self) -> bool {
        let in_flight = self
            .records
            .iter()
            .filter(|record| matches!(record.state, State::InFlight));
        self.link_is_up && in_flight.count() < IN_FLIGHT
    }

    /// The time now. One that is earlier than the last one counts as the last one.
    fn advance(&mut self, now: Duration) -> Duration {
        self.now = self.now.max(now);
        self.now
    }
}
