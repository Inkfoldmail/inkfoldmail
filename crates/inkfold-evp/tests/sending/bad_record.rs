//! A simulated link on which bodies take time, and a vault that closes it at a bad record (SCR-043). Time
//! is a number that jumps from one event to the next.

use core::time::Duration;
use std::collections::{BTreeSet, VecDeque};

use inkfold_evp::{Answer, Backoff, Key, Offer, Window};
use proptest::prelude::*;

use crate::{SEED, key, ms, s};

const CONNECT: Duration = Duration::from_secs(1);
const WORK: Duration = Duration::from_millis(500);
const DAY: Duration = Duration::from_hours(24);

/// How the vault treats a bad record.
#[derive(Clone, Copy, Debug)]
enum Vault {
    /// It handles frames in the order in which they arrive, and closes at the bad one.
    InOrder,
    /// It answers every good frame that was sent before the bad one arrived, then closes.
    AnswersFirst,
    /// It closes when the bad frame has arrived. Good frames in work get no answer.
    ClosesAtOnce,
}

#[derive(Clone, Debug)]
struct Mail {
    offered: Duration,
    body: Duration,
    bad: bool,
}

fn good(offered: Duration, body: Duration) -> Mail {
    Mail {
        offered,
        body,
        bad: false,
    }
}

fn bad(offered: Duration) -> Mail {
    Mail {
        offered,
        body: ms(200),
        bad: true,
    }
}

struct Run {
    vault: Vault,
    capacity: usize,
    seed: u64,
    /// The link breaks this long after each `Welcome`.
    link_life: Option<Duration>,
    /// At most 256 records, in the order of their offers.
    mail: Vec<Mail>,
}

/// One connection, from the attempt on.
struct Link {
    welcome: Duration,
    up: bool,
    /// The frames that the edge has taken for sending, one after another, and when the first one ends.
    wire: VecDeque<usize>,
    body_ends: Duration,
    /// The frames that have arrived, and when the first one is answered.
    work: VecDeque<usize>,
    work_ends: Duration,
    /// The good records that `Vault::AnswersFirst` still answers before it closes.
    closing: Option<BTreeSet<usize>>,
}

impl Link {
    fn opens_at(welcome: Duration) -> Self {
        Self {
            welcome,
            up: false,
            wire: VecDeque::new(),
            body_ends: Duration::ZERO,
            work: VecDeque::new(),
            work_ends: Duration::ZERO,
            closing: None,
        }
    }
}

impl Run {
    /// When each good record was delivered, up to `end`. The run stops early when all are.
    fn deliveries(&self, end: Duration) -> Vec<Option<Duration>> {
        let names: Vec<Key> = (0..=u8::MAX).map(key).take(self.mail.len()).collect();
        let mut window = Window::new(self.capacity, self.seed);
        let mut backoff = Backoff::default();
        let mut delivered = vec![None; self.mail.len()];
        let mut spool: VecDeque<usize> = (0..self.mail.len()).collect();
        let mut link = Link::opens_at(CONNECT);
        let mut now = Duration::ZERO;
        let missing = |delivered: &[Option<Duration>]| {
            self.mail
                .iter()
                .zip(delivered)
                .any(|(mail, at)| !mail.bad && at.is_none())
        };

        while now <= end && missing(&delivered) {
            let mut lost = false;
            if !link.up && now >= link.welcome {
                link.up = true;
                window.link_up();
                backoff.succeeded();
            }
            if link.up {
                if now >= link.work_ends
                    && let Some(n) = link.work.pop_front()
                {
                    link.work_ends = now + WORK;
                    if self.mail[n].bad {
                        lost = matches!(self.vault, Vault::InOrder);
                    } else {
                        assert_eq!(window.ack(names[n]), Answer::Delivered);
                        delivered[n] = Some(now);
                        if let Some(closing) = &mut link.closing {
                            closing.remove(&n);
                        }
                    }
                }
                if now >= link.body_ends
                    && let Some(n) = link.wire.pop_front()
                {
                    window.body_sent(names[n], now);
                    if let Some(next) = link.wire.front() {
                        link.body_ends = now + self.mail[*next].body;
                    }
                    if link.work.is_empty() {
                        link.work_ends = now + WORK;
                    }
                    link.work.push_back(n);
                    if self.mail[n].bad {
                        lost |= matches!(self.vault, Vault::ClosesAtOnce);
                        if matches!(self.vault, Vault::AnswersFirst) {
                            let sent = link.wire.iter().chain(&link.work).copied();
                            link.closing.get_or_insert_with(|| {
                                sent.filter(|n| !self.mail[*n].bad).collect()
                            });
                        }
                    }
                }
                lost |= link.closing.as_ref().is_some_and(BTreeSet::is_empty);
                lost |= self
                    .link_life
                    .is_some_and(|life| now >= link.welcome + life);
            }
            if lost {
                window.link_down(now);
                backoff.failed();
                link = Link::opens_at(now + backoff.wait() + CONNECT);
            }
            while let Some(n) = spool.front().filter(|n| self.mail[**n].offered <= now) {
                if window.offer(names[*n]) == Offer::Full {
                    break;
                }
                spool.pop_front();
            }
            while let Some(record) = window.send(now) {
                let Some(n) = names.iter().position(|name| *name == record) else {
                    unreachable!("sent, but never offered")
                };
                if link.wire.is_empty() {
                    link.body_ends = now + self.mail[n].body;
                }
                link.wire.push_back(n);
            }

            let arrival = spool.front().map(|n| self.mail[*n].offered);
            let events = [
                (!link.up).then_some(link.welcome),
                link.wire.front().map(|_| link.body_ends),
                link.work.front().map(|_| link.work_ends),
                self.link_life
                    .filter(|_| link.up)
                    .map(|life| link.welcome + life),
                arrival.filter(|at| *at > now),
                window.next_send(now),
            ];
            let Some(next) = events.into_iter().flatten().min() else {
                break;
            }; // stuck for ever
            assert!(next > now, "time stands still");
            now = next;
        }
        delivered
    }

    /// When the last good record was delivered.
    fn all_delivered(&self, end: Duration) -> Duration {
        let good = self
            .mail
            .iter()
            .zip(self.deliveries(end))
            .filter(|(mail, _)| !mail.bad);
        let left = good.clone().filter(|(_, at)| at.is_none()).count();
        assert_eq!(left, 0, "good records never delivered");
        good.filter_map(|(_, at)| at).max().unwrap_or_default()
    }
}

/// The case that starved the long record under the first version of SCR-043.
#[test]
fn a_body_of_25_seconds_passes_a_bad_record_that_comes_1_second_later() {
    for seed in 0..50 {
        let mail = vec![good(s(0), s(25)), bad(s(1))];
        let run = Run {
            vault: Vault::ClosesAtOnce,
            capacity: 64,
            seed,
            link_life: None,
            mail,
        };
        run.all_delivered(DAY);
    }
}

/// The case that starved it under the second one, which counted the 10 minutes from the first byte.
#[test]
fn a_body_of_1_000_seconds_passes_a_bad_record() {
    for vault in [Vault::InOrder, Vault::AnswersFirst, Vault::ClosesAtOnce] {
        for seed in 0..50 {
            let mail = vec![good(s(0), s(1_000)), bad(s(1))];
            let run = Run {
                vault,
                capacity: 64,
                seed,
                link_life: None,
                mail,
            };
            run.all_delivered(DAY);
        }
    }
}

/// The case that starved good records without a random wait: a middlebox that cuts on a timer.
#[test]
fn a_link_that_breaks_every_30_seconds_delivers_200_records_of_28_seconds() {
    for seed in 0..10 {
        let mail = vec![good(s(0), s(28)); 200];
        let link_life = Some(s(30));
        let run = Run {
            vault: Vault::InOrder,
            capacity: 64,
            seed,
            link_life,
            mail,
        };
        run.all_delivered(2 * DAY);
    }
}

#[test]
fn good_mail_every_minute_passes_a_bad_record() {
    for vault in [Vault::InOrder, Vault::AnswersFirst, Vault::ClosesAtOnce] {
        let mut mail = vec![bad(s(0))];
        mail.extend((0..240).map(|minute| good(s(60 * minute), ms(200))));
        let run = Run {
            vault,
            capacity: 64,
            seed: SEED,
            link_life: None,
            mail,
        };
        run.all_delivered(s(60 * 260));
    }
}

fn mail() -> impl Strategy<Value = Vec<Mail>> {
    let good = (0..1_800_u64, 10..120_000_u64).prop_map(|(at, body)| good(s(at), ms(body)));
    let bad = (0..1_800_u64).prop_map(|at| bad(s(at)));
    (
        prop::collection::vec(good, 1..40),
        prop::collection::vec(bad, 1..4),
    )
        .prop_map(|(a, b)| {
            let mut mail = [a, b].concat();
            mail.sort_by_key(|mail| mail.offered);
            mail
        })
}

proptest! {
    #[test]
    fn every_good_record_passes_the_bad_ones(
        vault in prop_oneof![
            Just(Vault::InOrder),
            Just(Vault::AnswersFirst),
            Just(Vault::ClosesAtOnce),
        ],
        capacity in 4..64_usize,
        seed in any::<u64>(),
        mail in mail(),
    ) {
        Run { vault, capacity, seed, link_life: None, mail }.all_delivered(2 * DAY);
    }
}
