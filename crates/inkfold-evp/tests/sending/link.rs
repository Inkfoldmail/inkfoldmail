//! A simulated link between the window and a small fake vault, with every fault the card names.

use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet};

use inkfold_evp::{Answer, Backoff, IN_FLIGHT, Key, Offer, Window};
use proptest::prelude::*;

use crate::{SEED, key, s};

/// The vault: it stores a record once, however often it arrives.
#[derive(Default)]
struct FakeVault {
    seen: BTreeSet<Key>,
    stored: Vec<Key>,
}

impl FakeVault {
    fn store(&mut self, record: Key) {
        if self.seen.insert(record) {
            self.stored.push(record);
        }
    }
}

#[derive(Clone, Copy)]
enum Reply {
    Ack,
    Nack(u32),
}

/// The steps of a record's own backoff: one for each refusal, and one for each loss that it takes.
const STEPS: [u64; 8] = [5, 10, 20, 40, 80, 160, 320, 600];

/// One thing that happens. A `usize` picks one of the messages on their way.
#[derive(Clone, Debug)]
enum Step {
    Offer(u8),
    TimePasses(u64),
    LinkUp,
    LinkDown,
    Send,
    /// The last byte of a record's body has left the edge, or the caller says so by mistake.
    BodySent(u8),
    RecordIsLost(usize),
    VaultStores(usize),
    /// Stored, but the `Ack` is withheld or lost.
    VaultStoresInSilence(usize),
    VaultRefuses(usize, u32),
    AnswerArrives(usize),
    /// It arrives, and a copy of it is still on its way.
    AnswerArrivesAndRepeats(usize),
    AnswerIsLost(usize),
    /// An `Ack` that the vault never gave, for a record that is not in flight.
    StrayAck(u8),
}

fn step() -> impl Strategy<Value = Step> {
    let n = any::<usize>;
    prop_oneof![
        6 => (0..12_u8).prop_map(Step::Offer),
        3 => prop_oneof![0..12_u64, 0..700_u64].prop_map(Step::TimePasses),
        4 => Just(Step::LinkUp),
        1 => Just(Step::LinkDown),
        12 => Just(Step::Send),
        6 => (0..12_u8).prop_map(Step::BodySent),
        1 => n().prop_map(Step::RecordIsLost),
        4 => n().prop_map(Step::VaultStores),
        1 => n().prop_map(Step::VaultStoresInSilence),
        2 => (n(), prop_oneof![Just(0), 0..2_000_u32, Just(u32::MAX)])
            .prop_map(|(at, wait)| Step::VaultRefuses(at, wait)),
        6 => n().prop_map(Step::AnswerArrives),
        1 => n().prop_map(Step::AnswerArrivesAndRepeats),
        1 => n().prop_map(Step::AnswerIsLost),
        2 => (0..12_u8).prop_map(Step::StrayAck),
    ]
}

/// The window, the vault, the messages between them, and the test's own account of what must hold.
struct Simulation {
    window: Window,
    capacity: usize,
    vault: FakeVault,
    now: Duration,
    up: bool,
    /// Messages on their way. They outlive the link, which is harsher than TCP.
    records: Vec<Key>,
    answers: Vec<(Key, Reply)>,
    accepted: BTreeSet<Key>,
    /// Accepted and not yet delivered, in the order in which they go, each with the earliest and the
    /// latest time from which it may go. The two differ after a loss, where the wait is random.
    held: Vec<(Key, Duration, Duration)>,
    /// In the order of the sends, each with the time of its last byte.
    in_flight: Vec<(Key, Option<Duration>)>,
    steps: BTreeMap<Key, usize>,
    marked: BTreeSet<Key>,
}

/// Takes one of the messages, if there is any.
fn take<T>(messages: &mut Vec<T>, pick: usize) -> Option<T> {
    let at = pick.checked_rem(messages.len())?;
    Some(messages.remove(at))
}

impl Simulation {
    fn new(capacity: usize, seed: u64) -> Self {
        Self {
            window: Window::new(capacity, seed),
            capacity,
            vault: FakeVault::default(),
            now: Duration::ZERO,
            up: false,
            records: Vec::new(),
            answers: Vec::new(),
            accepted: BTreeSet::new(),
            held: Vec::new(),
            in_flight: Vec::new(),
            steps: BTreeMap::new(),
            marked: BTreeSet::new(),
        }
    }

    fn flies(&self, record: Key) -> bool {
        self.in_flight.iter().any(|(other, _)| *other == record)
    }

    fn offer(&mut self, record: Key) {
        let expected = if self.held.iter().any(|(held, ..)| *held == record) {
            Offer::AlreadyHeld
        } else if self.held.len() == self.capacity {
            Offer::Full
        } else {
            self.held.push((record, Duration::ZERO, Duration::ZERO));
            self.accepted.insert(record);
            Offer::Held
        };
        assert_eq!(self.window.offer(record), expected);
    }

    /// The next step of a record's own backoff, in seconds.
    fn next_step(&mut self, record: Key) -> u64 {
        let taken = self.steps.entry(record).or_default();
        *taken += 1;
        STEPS[(*taken - 1).min(STEPS.len() - 1)]
    }

    /// The record waits from now on, at least and at most this long, in its place.
    fn waits(&mut self, record: Key, least: Duration, most: Duration) {
        let (now, held) = (self.now, self.held.iter_mut());
        for held in held.filter(|held| held.0 == record) {
            *held = (record, now + least, now + most);
        }
    }

    /// What the loss of a link does: the first one sent takes a step, goes last and is marked.
    fn lose(&mut self) {
        let lost = std::mem::take(&mut self.in_flight);
        for (record, _) in &lost {
            self.waits(*record, Duration::ZERO, Duration::ZERO);
        }
        if let Some((first, _)) = lost.first() {
            let step = s(self.next_step(*first));
            self.waits(*first, step / 2, step);
            self.held.sort_by_key(|(record, ..)| record == first);
            self.marked.insert(*first);
        }
    }

    fn link_down(&mut self) {
        self.window.link_down(self.now);
        self.up = false;
        self.lose();
    }

    fn link_up(&mut self) {
        self.see_the_time();
        self.window.link_up();
        self.up = true;
        self.lose(); // of a link that was still up; nothing is in flight on another one
    }

    /// `link_up` takes no time, so it counts from the last one that the window was told.
    fn see_the_time(&mut self) {
        self.window.body_sent(key(u8::MAX), self.now); // unknown, so nothing else changes
    }

    fn body_sent(&mut self, record: Key) {
        self.window.body_sent(record, self.now);
        for (_, sent) in self
            .in_flight
            .iter_mut()
            .filter(|(other, _)| *other == record)
        {
            sent.get_or_insert(self.now);
        }
    }

    /// Whether the mark of a record holds it back now.
    fn is_held_back(&self, record: Key) -> bool {
        let blocks = |(other, sent): &(Key, Option<Duration>)| {
            self.marked.contains(other) && sent.is_none_or(|sent| self.now < sent + s(600))
        };
        self.marked.contains(&record) && self.in_flight.iter().any(blocks)
    }

    fn send(&mut self) -> bool {
        // The first one that may go for certain, whatever the random waits are.
        let certain = self.held.iter().position(|(record, _, latest)| {
            *latest <= self.now && !self.flies(*record) && !self.is_held_back(*record)
        });
        let Some(record) = self.window.send(self.now) else {
            let idle = !self.up || self.in_flight.len() == IN_FLIGHT || certain.is_none();
            assert!(idle, "a record that may go was held back");
            return false;
        };
        assert!(self.up, "sent without a link");
        assert!(!self.flies(record), "sent twice on one link");
        assert!(
            !self.is_held_back(record),
            "sent beside another marked record"
        );
        let place = self.held.iter().position(|(held, ..)| *held == record);
        let Some(place) = place else {
            unreachable!("sent, but not held")
        };
        assert!(self.held[place].1 <= self.now, "sent too early");
        assert!(
            certain.is_none_or(|first| place <= first),
            "sent out of turn"
        );
        self.in_flight.push((record, None));
        self.records.push(record);
        true
    }

    fn answer(&mut self, record: Key, reply: Reply) {
        let in_flight = self.flies(record);
        self.in_flight.retain(|(other, _)| *other != record);
        let (answer, expected) = match reply {
            Reply::Ack => (self.window.ack(record), Answer::Delivered),
            Reply::Nack(wait) => (self.window.nack(record, wait, self.now), Answer::WaitsAgain),
        };
        assert_eq!(
            answer,
            if in_flight {
                expected
            } else {
                Answer::NotInFlight
            }
        );
        match answer {
            Answer::Delivered => {
                assert!(
                    self.vault.seen.contains(&record),
                    "delivered, but the vault has no such record"
                );
                self.held.retain(|(held, ..)| *held != record);
                self.steps.remove(&record);
                self.marked.remove(&record);
            }
            Answer::WaitsAgain => {
                let Reply::Nack(wait) = reply else {
                    unreachable!("an Ack is no refusal")
                };
                let wait = s(self.next_step(record).max(wait.into()));
                self.waits(record, wait, wait);
            }
            Answer::NotInFlight => {}
        }
    }

    fn step(&mut self, step: &Step) {
        match *step {
            Step::Offer(n) => self.offer(key(n)),
            Step::TimePasses(seconds) => self.now += s(seconds),
            Step::LinkUp => self.link_up(),
            Step::LinkDown => self.link_down(),
            Step::Send => _ = self.send(),
            Step::BodySent(n) => self.body_sent(key(n)),
            Step::RecordIsLost(at) => _ = take(&mut self.records, at),
            Step::VaultStores(at) => {
                if let Some(record) = take(&mut self.records, at) {
                    self.vault.store(record);
                    self.answers.push((record, Reply::Ack));
                }
            }
            Step::VaultStoresInSilence(at) => {
                if let Some(record) = take(&mut self.records, at) {
                    self.vault.store(record);
                }
            }
            Step::VaultRefuses(at, wait) => {
                if let Some(record) = take(&mut self.records, at) {
                    self.answers.push((record, Reply::Nack(wait)));
                }
            }
            Step::AnswerArrives(at) => {
                if let Some((record, reply)) = take(&mut self.answers, at) {
                    self.answer(record, reply);
                }
            }
            Step::AnswerArrivesAndRepeats(at) => {
                if let Some((record, reply)) = take(&mut self.answers, at) {
                    self.answers.push((record, reply));
                    self.answer(record, reply);
                }
            }
            Step::AnswerIsLost(at) => _ = take(&mut self.answers, at),
            Step::StrayAck(n) => {
                if !self.flies(key(n)) {
                    self.answer(key(n), Reply::Ack);
                }
            }
        }
        self.check();
    }

    /// What must hold after every step.
    fn check(&self) {
        assert!(self.in_flight.len() <= IN_FLIGHT);
        assert!(self.window.len() <= self.capacity);
        assert_eq!(
            self.window.len(),
            self.held.len(),
            "a record left without an Ack of the vault"
        );
    }

    /// The faults end: a new link, and a vault that answers each record at once.
    fn recover(&mut self) {
        self.link_down();
        self.records.clear();
        self.answers.clear();
        self.link_up();
        while let Some(next) = self.window.next_send(self.now) {
            assert!(next >= self.now, "a time that has passed");
            self.now = next;
            assert!(
                self.send(),
                "nothing may go at the time that next_send gave"
            );
            self.step(&Step::VaultStores(0));
            self.step(&Step::AnswerArrives(0));
        }
        assert!(self.window.is_empty());
        let mut stored = self.vault.stored.clone();
        stored.sort_unstable();
        assert!(
            stored.iter().eq(&self.accepted),
            "not every accepted record is stored exactly once"
        );
    }
}

proptest! {
    #[test]
    fn every_accepted_record_is_stored_exactly_once(
        capacity in 0..9_usize,
        seed in any::<u64>(),
        steps in prop::collection::vec(step(), 0..300),
    ) {
        let mut simulation = Simulation::new(capacity, seed);
        for step in &steps {
            simulation.step(step);
        }
        simulation.recover();
    }
}

/// Spec B10.3, "a 3-day vault outage", with mail in the window from before it.
#[test]
fn a_3_day_outage_loses_nothing_and_sends_nothing() {
    let mut simulation = Simulation::new(6, SEED);
    simulation.link_up();
    for n in 0..6 {
        simulation.step(&Step::Offer(n));
    }
    while simulation.send() {}
    // The vault has stored one of the four when the link breaks, and its Ack is lost.
    simulation.step(&Step::VaultStoresInSilence(0));
    simulation.link_down();

    let mut link = Backoff::default();
    let mut attempts = 0;
    while simulation.now <= Duration::from_hours(72) {
        attempts += 1;
        assert!(attempts <= 438, "too many attempts");
        link.failed();
        assert_eq!(simulation.window.next_send(simulation.now), None);
        simulation.step(&Step::Send);
        simulation.step(&Step::Offer(6));
        simulation.now += link.wait();
    }
    assert_eq!(attempts, 438);
    assert_eq!(simulation.window.len(), 6);
    assert_eq!(simulation.vault.stored.len(), 1);

    let end = simulation.now;
    simulation.recover();
    assert_eq!(simulation.now, end, "all six go at once");
    assert_eq!(simulation.vault.stored.len(), 6);
}
