//! When to send, wait and send again (spec B5.3, "Semantics"). No I/O and no clock: the caller passes
//! the time in, as a `Duration` since a start of its choice.

use alloc::vec::Vec;
use core::time::Duration;

/// Spec B5.3: "at most 4 frames in flight".
pub const IN_FLIGHT: usize = 4;

/// Spec B5.3: "backoff from 5 s, doubling to 10 minutes".
const FIRST_WAIT: Duration = Duration::from_secs(5);
const LONGEST_WAIT: Duration = Duration::from_secs(600);

/// SCR-043, sentence 3: how long a marked record without an answer holds back the other marked ones,
/// counted from the last byte of its body.
const MARK_HOLDS: Duration = Duration::from_secs(600);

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
    /// Its place in the order of the sends, and when the write of its last byte returned: none while the
    /// body is going.
    InFlight(u64, Option<Duration>),
}

struct Record {
    key: Key,
    state: State,
    /// One step for each `Nack`, and one for each lost link on which it was the first without an answer.
    backoff: Backoff,
    /// It was the first without an answer when a link was lost, so it may be what the vault closes at.
    marked: bool,
}

impl Record {
    /// From when on it may go, if it waits and the passing of time is enough.
    fn goes_from(&self, marked_from: Duration) -> Option<Duration> {
        match self.state {
            State::Waiting(from) if !self.marked => Some(from),
            State::Waiting(from) if marked_from < Duration::MAX => Some(from.max(marked_from)),
            _ => None,
        }
    }
}

/// The records that wait for delivery, at most [`IN_FLIGHT`] of them sent and not yet answered.
///
/// No timer ends the wait for an `Ack`: during a migration the vault withholds it on purpose.
pub struct Window {
    /// In the order of the offers, but a record that takes a step at a lost link goes to the end.
    /// shortcut: every call walks it, use a map if a capacity in the thousands shows up in a profile.
    records: Vec<Record>,
    capacity: usize,
    link_is_up: bool,
    now: Duration,
    /// How many records were sent so far.
    sends: u64,
    /// The state of the random numbers.
    seed: u64,
}

impl Window {
    /// An empty window for at most `capacity` records. The link is down. The seed is no secret, but it
    /// should differ from one start of the process to the next.
    #[must_use]
    pub fn new(capacity: usize, seed: u64) -> Self {
        Self {
            records: Vec::new(),
            capacity,
            link_is_up: false,
            now: Duration::ZERO,
            sends: 0,
            seed,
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
            backoff: Backoff::default(),
            marked: false,
        });
        Offer::Held
    }

    /// The link is up, which means after `Welcome`. If it was up already, the old one counts as lost.
    pub fn link_up(&mut self) {
        if self.link_is_up {
            self.link_down(self.now);
        }
        self.link_is_up = true;
    }

    /// The link is lost, also when the edge closed it itself: what was in flight waits again, and may go as
    /// soon as the link is up. Only the one of them that was sent first waits a step of its own backoff,
    /// goes behind all others and is marked, because a vault that closes the link at a bad record leaves
    /// that one first without an answer (SCR-043).
    pub fn link_down(&mut self, now: Duration) {
        let now = self.advance(now);
        self.link_is_up = false;
        let mut first = None;
        for (index, record) in self.records.iter_mut().enumerate() {
            if let State::InFlight(place, _) = record.state {
                record.state = State::Waiting(Duration::ZERO);
                first = Some(first.map_or((place, index), |other| (place, index).min(other)));
            }
        }
        if let Some((_, index)) = first {
            let mut record = self.records.remove(index);
            record.marked = true;
            record.backoff.failed();
            let wait = self.spread(record.backoff.wait());
            record.state = State::Waiting(now.saturating_add(wait));
            self.records.push(record);
        }
    }

    /// The first record that may go now. It is in flight from here on, so send it. Call again until there
    /// is none.
    #[must_use]
    pub fn send(&mut self, now: Duration) -> Option<Key> {
        let now = self.advance(now);
        if !self.may_send() {
            return None;
        }
        let marked_from = self.marked_from();
        let may_go = |record: &&mut Record| {
            record
                .goes_from(marked_from)
                .is_some_and(|from| from <= now)
        };
        let record = self.records.iter_mut().find(may_go)?;
        record.state = State::InFlight(self.sends, None);
        self.sends = self.sends.saturating_add(1);
        Some(record.key)
    }

    /// The edge's write of the last byte of a record in flight returned. If this call is forgotten, a
    /// marked record without an answer holds back the other marked ones until the link is lost.
    pub fn body_sent(&mut self, key: Key, now: Duration) {
        let now = self.advance(now);
        for record in self.records.iter_mut().filter(|record| record.key == key) {
            if let State::InFlight(_, sent) = &mut record.state {
                sent.get_or_insert(now);
            }
        }
    }

    /// When to call [`send`](Self::send) again: the earliest time at which a waiting record may go, `now`
    /// if one may go already. None if no passing of time lets one go: nothing waits, the link is down,
    /// [`IN_FLIGHT`] records are unanswered, or only marked ones wait and the body of another marked one is
    /// still going. Ask again after every event.
    #[must_use]
    pub fn next_send(&mut self, now: Duration) -> Option<Duration> {
        let now = self.advance(now);
        if !self.may_send() {
            return None;
        }
        let marked_from = self.marked_from();
        let times = self
            .records
            .iter()
            .filter_map(|record| record.goes_from(marked_from));
        times.min().map(|from| from.max(now))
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
        record.backoff.failed();
        let wait = record
            .backoff
            .wait()
            .max(Duration::from_secs(retry_after_s.into()));
        record.state = State::Waiting(now.saturating_add(wait));
        Answer::WaitsAgain
    }

    /// How many records have taken eight steps of their own backoff or more: each may be bad, or too long for
    /// the link (SCR-043, the edge's duty 5). It only counts.
    #[must_use]
    pub fn may_be_bad(&self) -> usize {
        let at_the_longest = |record: &&Record| record.backoff.wait() >= LONGEST_WAIT;
        self.records.iter().filter(at_the_longest).count()
    }

    /// Where the record is, if it is in flight.
    fn in_flight(&self, key: Key) -> Option<usize> {
        self.records
            .iter()
            .position(|record| record.key == key && matches!(record.state, State::InFlight(..)))
    }

    fn may_send(&self) -> bool {
        let in_flight = self
            .records
            .iter()
            .filter(|record| matches!(record.state, State::InFlight(..)));
        self.link_is_up && in_flight.count() < IN_FLIGHT
    }

    /// From when on a marked record may go beside those in flight: `Duration::MAX` while the body of a
    /// marked one is still going.
    fn marked_from(&self) -> Duration {
        let marked = self.records.iter().filter(|record| record.marked);
        let ends = marked.filter_map(|record| match record.state {
            State::InFlight(_, Some(sent)) => Some(sent.saturating_add(MARK_HOLDS)),
            State::InFlight(_, None) => Some(Duration::MAX),
            State::Waiting(_) => None,
        });
        ends.max().unwrap_or_default()
    }

    /// A new random time from half of the step to the whole of it (`SplitMix64`; nothing cryptographic).
    /// It keeps a record from falling due at the same point of every link, where one that breaks on a timer
    /// would never deliver it.
    fn spread(&mut self, step: Duration) -> Duration {
        self.seed = self.seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mixed = (self.seed ^ (self.seed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        let half = step.as_secs().saturating_mul(500); // of the step, in milliseconds
        let part = (mixed ^ (mixed >> 31)) % half.saturating_add(1);
        Duration::from_millis(half.saturating_add(part))
    }

    /// The time now. One that is earlier than the last one counts as the last one.
    fn advance(&mut self, now: Duration) -> Duration {
        self.now = self.now.max(now);
        self.now
    }
}
