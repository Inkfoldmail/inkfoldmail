//! A simulated link between the window and a small fake vault, with every fault the card names.

use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet};

use inkfold_evp::{Answer, Backoff, IN_FLIGHT, Key, Offer, Window};
use proptest::prelude::*;

use crate::{key, s};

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

/// The least a record waits after its first, second, third refusal, and so on.
const STEPS: [u64; 8] = [5, 10, 20, 40, 80, 160, 320, 600];

/// One thing that happens. A `usize` picks one of the messages on their way.
#[derive(Clone, Debug)]
enum Step {
    Offer(u8),
    TimePasses(u64),
    LinkUp,
    LinkDown,
    Send,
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
    /// Accepted and not yet delivered, each with the earliest time at which it may go.
    held: BTreeMap<Key, Duration>,
    in_flight: BTreeSet<Key>,
    refusals: BTreeMap<Key, usize>,
}

/// Takes one of the messages, if there is any.
fn take<T>(messages: &mut Vec<T>, pick: usize) -> Option<T> {
    let at = pick.checked_rem(messages.len())?;
    Some(messages.remove(at))
}

impl Simulation {
    fn new(capacity: usize) -> Self {
        Self {
            window: Window::new(capacity),
            capacity,
            vault: FakeVault::default(),
            now: Duration::ZERO,
            up: false,
            records: Vec::new(),
            answers: Vec::new(),
            accepted: BTreeSet::new(),
            held: BTreeMap::new(),
            in_flight: BTreeSet::new(),
            refusals: BTreeMap::new(),
        }
    }

    fn offer(&mut self, record: Key) {
        let expected = if self.held.contains_key(&record) {
            Offer::AlreadyHeld
        } else if self.held.len() == self.capacity {
            Offer::Full
        } else {
            self.held.insert(record, Duration::ZERO);
            self.accepted.insert(record);
            Offer::Held
        };
        assert_eq!(self.window.offer(record), expected);
    }

    fn link_down(&mut self) {
        self.window.link_down();
        self.up = false;
        for record in std::mem::take(&mut self.in_flight) {
            self.held.insert(record, Duration::ZERO);
        }
    }

    fn link_up(&mut self) {
        self.window.link_up();
        self.up = true;
    }

    fn send(&mut self) -> bool {
        let Some(record) = self.window.send(self.now) else {
            let may_go = |(record, from): (&Key, &Duration)| {
                !self.in_flight.contains(record) && *from <= self.now
            };
            let idle =
                !self.up || self.in_flight.len() == IN_FLIGHT || !self.held.iter().any(may_go);
            assert!(idle, "a record that may go was held back");
            return false;
        };
        assert!(self.up, "sent without a link");
        assert!(
            self.held.get(&record).is_some_and(|from| *from <= self.now),
            "sent too early"
        );
        assert!(self.in_flight.insert(record), "sent twice on one link");
        self.records.push(record);
        true
    }

    fn answer(&mut self, record: Key, reply: Reply) {
        let in_flight = self.in_flight.remove(&record);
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
                self.held.remove(&record);
                self.refusals.remove(&record);
            }
            Answer::WaitsAgain => {
                let Reply::Nack(wait) = reply else {
                    unreachable!("an Ack is no refusal")
                };
                let refusals = self.refusals.entry(record).or_default();
                let own = STEPS[(*refusals).min(STEPS.len() - 1)];
                *refusals += 1;
                self.held.insert(record, self.now + s(own.max(wait.into())));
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
                if !self.in_flight.contains(&key(n)) {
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
        steps in prop::collection::vec(step(), 0..300),
    ) {
        let mut simulation = Simulation::new(capacity);
        for step in &steps {
            simulation.step(step);
        }
        simulation.recover();
    }
}

/// Spec B10.3, "a 3-day vault outage", with mail in the window from before it.
#[test]
fn a_3_day_outage_loses_nothing_and_sends_nothing() {
    let mut simulation = Simulation::new(6);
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
