#![forbid(unsafe_code)]
//! The queue of one message (SCR-005, sections 1 and 5; card T23c). The rows E1 to E6 are those of its table
//! "Twice, or not at all".

use core::time::Duration;
use std::collections::HashSet;

use inkfold_mta::DelayNotice;
use inkfold_mta::queue::{End, Fact, Outcome, Queue, QueueError, QueueStep, Report, of_one_domain};

const DAY: u64 = 1_440;
const NANO: Duration = Duration::from_nanos(1);
/// The usual life of a key: 21 days.
const LONG: Duration = min(21 * DAY);

const DELIVERED: Outcome = Outcome::Delivered(250);
const FAILED: Outcome = Outcome::Failed(Some(550));
const DEFERRED: Outcome = Outcome::Deferred(Some(451));

const fn min(minutes: u64) -> Duration {
    Duration::from_secs(minutes * 60)
}

/// What a start of the edge does: a new queue, and the journal's facts.
fn restart(recipients: u8, key_ends: Duration, journal: &[Fact]) -> Result<Queue, QueueError> {
    let mut queue = Queue::new(recipients, key_ends)?;
    for fact in journal {
        queue.apply(fact)?;
    }
    Ok(queue)
}

fn attempted(ended: Duration, results: &[(u8, Outcome)]) -> Fact {
    Fact::Attempted {
        ended,
        results: results.to_vec(),
    }
}

fn reserved(id: u8, report: Report) -> Fact {
    Fact::Reserved {
        id: [id; 16],
        report,
    }
}

fn bounce(places: &[u8]) -> Report {
    Report::Bounce(places.to_vec())
}

fn make(id: u8, report: Report) -> QueueStep {
    QueueStep::Report {
        id: [id; 16],
        report,
    }
}

/// Test 4 of SCR-005.
#[test]
fn after_a_restart_only_the_domain_without_a_result_is_tried() -> Result<(), QueueError> {
    let domains = ["a.example", "b.example", "a.example"];
    let queue = restart(3, LONG, &[])?;
    assert_eq!(queue.step(min(0)), QueueStep::Attempt(vec![0, 1, 2]));
    assert_eq!(of_one_domain(&[0, 1, 2], &domains), [0, 2]);

    let journal = [attempted(min(1), &[(0, DELIVERED), (2, DELIVERED)])];
    let queue = restart(3, LONG, &journal)?;
    assert_eq!(queue.step(min(1)), QueueStep::Attempt(vec![1]));
    assert_eq!(queue.pending(), [1]);
    Ok(())
}

/// Rows E1 to E6: what is in the journal when the edge stops, and what it does after the start.
#[test]
fn a_stop_at_each_row_of_the_table() -> Result<(), QueueError> {
    let failed = attempted(min(0), &[(0, FAILED)]);
    let held = reserved(7, bounce(&[0]));
    let rows = [
        // The attempt left no result, so it is made again: no copy is out in E1, one may be in E3, one is in E4.
        ("E1, E3, E4", vec![], QueueStep::Attempt(vec![0])),
        (
            "E3, the edge lives",
            vec![attempted(min(0), &[(0, Outcome::Unanswered)])],
            QueueStep::WaitUntil(min(2)),
        ),
        (
            "E5",
            vec![attempted(min(0), &[(0, DELIVERED)])],
            QueueStep::Record(Fact::Ended(End::Delivered)),
        ),
        (
            "E6, before the id",
            vec![failed.clone()],
            QueueStep::Reserve(bounce(&[0])),
        ),
        (
            "E6, with the id",
            vec![failed.clone(), held.clone()],
            make(7, bounce(&[0])),
        ),
        (
            "E6, stored",
            vec![failed, held, Fact::Stored([7; 16])],
            QueueStep::Record(Fact::Ended(End::Undelivered)),
        ),
    ];
    for (row, journal, expected) in rows {
        assert_eq!(
            restart(1, LONG, &journal)?.step(min(0)),
            expected,
            "row: {row}"
        );
    }
    Ok(())
}

/// The CEO's decision of 2026-12-29: a message that may have arrived is never shown as failed. So the mark of an
/// attempt without an answer stays, whatever comes after it, to the end of the message.
#[test]
fn an_attempt_without_an_answer_is_never_forgotten() -> Result<(), QueueError> {
    let unanswered = attempted(min(0), &[(0, Outcome::Unanswered), (1, FAILED)]);
    let queue = restart(2, LONG, std::slice::from_ref(&unanswered))?;
    assert_eq!(queue.step(min(2)), QueueStep::Attempt(vec![0]));

    let ends = [
        // Refused for good by the next attempt.
        (min(2), Some(FAILED), FAILED),
        // Put off by the next attempt, and then the queue's end.
        (min(5 * DAY), Some(DEFERRED), DEFERRED),
        // The queue's end with nothing in between.
        (min(5 * DAY), None, Outcome::Unanswered),
    ];
    for (age, next, last) in ends {
        let mut journal = vec![unanswered.clone()];
        journal.extend(next.map(|outcome| attempted(min(2), &[(0, outcome)])));
        let queue = restart(2, LONG, &journal)?;
        assert_eq!(queue.step(age), QueueStep::Reserve(bounce(&[0, 1])));

        journal.push(reserved(1, bounce(&[0, 1])));
        journal.push(Fact::Stored([1; 16]));
        journal.push(Fact::Ended(End::Undelivered));
        let queue = restart(2, LONG, &journal)?;
        assert_eq!(queue.step(age), QueueStep::Ended(End::Undelivered));
        assert_eq!(queue.last_outcome(0), Some(last));
        assert!(queue.went_unanswered(0), "last: {last:?}");
        assert!(!queue.went_unanswered(1), "last: {last:?}");
    }
    assert_eq!(queue.last_outcome(2), None);
    assert!(!queue.went_unanswered(2));
    Ok(())
}

#[test]
fn a_permanent_failure_is_final() -> Result<(), QueueError> {
    let mut queue = restart(1, LONG, &[attempted(min(0), &[(0, FAILED)])])?;
    // A retry would be due at 2 minutes.
    assert_eq!(queue.step(min(2)), QueueStep::Reserve(bounce(&[0])));
    assert_eq!(queue.pending(), []);
    assert_eq!(
        queue.apply(&attempted(min(2), &[(0, DELIVERED)])),
        Err(QueueError::Place)
    );
    Ok(())
}

/// SCR-005, R12, for recipients with different schedules: one is due while the other has its notice due.
#[test]
fn an_attempt_goes_before_the_notice_of_another_recipient() -> Result<(), QueueError> {
    let mut journal = vec![
        attempted(min(0), &[(1, DEFERRED)]),
        attempted(min(DAY - 1), &[(0, DEFERRED)]),
    ];
    let queue = restart(2, LONG, &journal)?;
    assert_eq!(queue.step(min(DAY)), QueueStep::Attempt(vec![1]));

    journal.push(attempted(min(DAY), &[(1, DEFERRED)]));
    let queue = restart(2, LONG, &journal)?;
    assert_eq!(
        queue.step(min(DAY)),
        QueueStep::Reserve(Report::Delay(DelayNotice::OneDay))
    );
    Ok(())
}

#[test]
fn an_attempt_goes_before_a_new_bounce_of_another_recipient() -> Result<(), QueueError> {
    let mut journal = vec![attempted(min(0), &[(0, FAILED)])];
    let queue = restart(2, LONG, &journal)?;
    assert_eq!(queue.step(min(0)), QueueStep::Attempt(vec![1]));

    journal.push(attempted(min(0), &[(1, DEFERRED)]));
    let queue = restart(2, LONG, &journal)?;
    assert_eq!(queue.step(min(0)), QueueStep::Reserve(bounce(&[0])));
    Ok(())
}

/// The vault keeps one of two bounces with one id, so a recipient that fails later needs a bounce of its own.
#[test]
fn a_reserved_bounce_never_changes_its_recipients() -> Result<(), QueueError> {
    let mut journal = vec![
        attempted(min(0), &[(0, FAILED), (1, DEFERRED)]),
        reserved(1, bounce(&[0])),
    ];
    // The edge was off meanwhile. The attempt that is due goes first, so that a full spool stops no mail.
    assert_eq!(
        restart(2, LONG, &journal)?.step(min(2)),
        QueueStep::Attempt(vec![1])
    );
    journal.push(attempted(min(3), &[(1, FAILED)]));
    assert_eq!(
        restart(2, LONG, &journal)?.step(min(3)),
        make(1, bounce(&[0]))
    );
    journal.push(Fact::Stored([1; 16]));
    assert_eq!(
        restart(2, LONG, &journal)?.step(min(3)),
        QueueStep::Reserve(bounce(&[1]))
    );
    journal.push(reserved(2, bounce(&[1])));
    assert_eq!(
        restart(2, LONG, &journal)?.step(min(3)),
        make(2, bounce(&[1]))
    );
    journal.push(Fact::Stored([2; 16]));
    assert_eq!(
        restart(2, LONG, &journal)?.step(min(3)),
        QueueStep::Record(Fact::Ended(End::Undelivered))
    );
    Ok(())
}

/// A bounce for a refused address does not wait five days for the others.
#[test]
fn a_bounce_is_made_while_others_are_still_tried() -> Result<(), QueueError> {
    let journal = [attempted(min(0), &[(0, DEFERRED), (1, FAILED)])];
    let queue = restart(2, LONG, &journal)?;
    assert_eq!(queue.step(min(0)), QueueStep::Reserve(bounce(&[1])));
    Ok(())
}

/// The earlier of 5 days and one hour before the key's end.
#[test]
fn the_queue_ends_after_five_days_or_an_hour_before_the_key() -> Result<(), QueueError> {
    // The age at which the key ends, and that at which the queue does, in minutes.
    let table = [
        (21 * DAY, 5 * DAY),
        (5 * DAY + 61, 5 * DAY),
        (5 * DAY + 60, 5 * DAY),
        (5 * DAY + 59, 5 * DAY - 1),
        (90, 30),
        (60, 0),
        (59, 0),
    ];
    for (key_ends, end) in table {
        let queue = restart(1, min(key_ends), &[])?;
        let end = min(end);
        assert_eq!(
            queue.step(end),
            QueueStep::Reserve(bounce(&[0])),
            "key ends: {key_ends}"
        );
        if let Some(before) = end.checked_sub(NANO) {
            assert_eq!(
                queue.step(before),
                QueueStep::Attempt(vec![0]),
                "key ends: {key_ends}"
            );
        }
    }
    // It waits for its end when that is before the next attempt.
    let journal = [attempted(min(29), &[(0, DEFERRED)])];
    assert_eq!(
        restart(1, min(90), &journal)?.step(min(29)),
        QueueStep::WaitUntil(min(30))
    );
    Ok(())
}

/// The edge was off until the key had ended: no bounce can be made, and the member sees "unknown".
#[test]
fn a_message_whose_key_ended_first_is_lost() -> Result<(), QueueError> {
    let deferred = attempted(min(0), &[(0, DEFERRED)]);
    let held = reserved(1, bounce(&[0]));
    for journal in [
        vec![],
        vec![deferred.clone()],
        vec![deferred.clone(), held.clone()],
    ] {
        let mut queue = restart(1, min(90), &journal)?;
        let lost = Fact::Ended(End::Lost);
        assert_ne!(
            queue.step(min(90).saturating_sub(NANO)),
            QueueStep::Record(lost.clone()),
            "journal: {journal:?}"
        );
        assert_eq!(queue.step(min(90)), QueueStep::Record(lost.clone()));
        queue.apply(&lost)?;
        assert_eq!(queue.step(min(90)), QueueStep::Ended(End::Lost));
    }
    // What is known already needs no key.
    let journal = [deferred, held, Fact::Stored([1; 16])];
    assert_eq!(
        restart(1, min(90), &journal)?.step(min(90)),
        QueueStep::Record(Fact::Ended(End::Undelivered))
    );
    Ok(())
}

/// Ruling 7 of card T23.
#[test]
fn a_clock_that_was_set_back_is_recorded_once() -> Result<(), QueueError> {
    let mut journal = vec![attempted(min(500), &[(0, DEFERRED)])];
    let set_back = Fact::ClockSetBack(min(10));
    assert_eq!(
        restart(1, LONG, &journal)?.step(min(10)),
        QueueStep::Record(set_back.clone())
    );
    journal.push(set_back);
    let queue = restart(1, LONG, &journal)?;
    assert_eq!(queue.step(min(10)), QueueStep::WaitUntil(min(12)));
    assert_eq!(queue.step(min(11)), QueueStep::WaitUntil(min(12)));
    assert_eq!(queue.step(min(12)), QueueStep::Attempt(vec![0]));
    Ok(())
}

/// One notice for the message, with one id across a restart, after every attempt that is due.
#[test]
fn a_notice_is_for_all_that_wait_and_comes_once() -> Result<(), QueueError> {
    let one_day = Report::Delay(DelayNotice::OneDay);
    let three_days = Report::Delay(DelayNotice::ThreeDays);
    let mut journal = vec![attempted(
        min(DAY - 1),
        &[(0, DEFERRED), (1, DEFERRED), (2, DELIVERED)],
    )];
    let queue = restart(3, LONG, &journal)?;
    assert_eq!(queue.step(min(DAY - 1)), QueueStep::WaitUntil(min(DAY)));
    assert_eq!(queue.step(min(DAY)), QueueStep::Reserve(one_day.clone()));
    assert_eq!(queue.pending(), [0, 1]);
    assert_eq!(queue.step(min(DAY + 1)), QueueStep::Attempt(vec![0, 1]));

    journal.push(reserved(1, one_day.clone()));
    let queue = restart(3, LONG, &journal)?;
    assert_eq!(queue.step(min(DAY)), make(1, one_day));

    journal.push(Fact::Stored([1; 16]));
    let queue = restart(3, LONG, &journal)?;
    assert_eq!(queue.step(min(DAY)), QueueStep::WaitUntil(min(DAY + 1)));

    journal.push(attempted(min(3 * DAY), &[(0, DEFERRED), (1, DEFERRED)]));
    let queue = restart(3, LONG, &journal)?;
    assert_eq!(
        queue.step(min(3 * DAY)),
        QueueStep::Reserve(three_days.clone())
    );
    journal.push(reserved(2, three_days));
    journal.push(Fact::Stored([2; 16]));
    let queue = restart(3, LONG, &journal)?;
    assert_eq!(
        queue.step(min(3 * DAY)),
        QueueStep::WaitUntil(min(3 * DAY + 5))
    );
    Ok(())
}

#[test]
fn the_recipient_that_waited_longest_is_tried_first() -> Result<(), QueueError> {
    // Place 3 was never tried, place 2 ended first.
    let journal = [
        attempted(min(0), &[(2, DEFERRED)]),
        attempted(min(1), &[(0, DEFERRED), (1, DEFERRED)]),
    ];
    let queue = restart(4, LONG, &journal)?;
    assert_eq!(queue.step(min(9)), QueueStep::Attempt(vec![3, 2, 0, 1]));
    assert_eq!(of_one_domain(&[3, 2, 0, 1], &[1, 2, 1, 2]), [3, 1]);
    assert_eq!(of_one_domain::<u8>(&[], &[]), []);
    assert_eq!(of_one_domain(&[3], &[1, 2]), []);
    Ok(())
}

#[test]
fn a_message_has_one_to_a_hundred_recipients() -> Result<(), QueueError> {
    for recipients in [0, 101, u8::MAX] {
        assert_eq!(
            Queue::new(recipients, LONG).err(),
            Some(QueueError::Recipients)
        );
    }
    for recipients in [1, 100] {
        assert_eq!(
            Queue::new(recipients, LONG)?.pending().len(),
            usize::from(recipients)
        );
    }
    Ok(())
}

/// Three recipients: delivered, in the stored bounce 1, and still tried.
#[test]
fn a_fact_that_contradicts_the_others_changes_nothing() -> Result<(), QueueError> {
    let one_day = Report::Delay(DelayNotice::OneDay);
    let before = restart(
        3,
        LONG,
        &[
            attempted(min(0), &[(0, DELIVERED), (1, FAILED), (2, DEFERRED)]),
            reserved(1, bounce(&[1])),
            Fact::Stored([1; 16]),
            reserved(2, one_day.clone()),
        ],
    )?;
    let table = [
        (attempted(min(2), &[]), QueueError::Place),
        (attempted(min(2), &[(0, FAILED)]), QueueError::Place),
        (attempted(min(2), &[(1, DELIVERED)]), QueueError::Place),
        (attempted(min(2), &[(3, DELIVERED)]), QueueError::Place),
        (
            attempted(min(2), &[(2, DELIVERED), (2, DEFERRED)]),
            QueueError::Place,
        ),
        (
            attempted(min(2), &[(2, DELIVERED), (0, DELIVERED)]),
            QueueError::Place,
        ),
        (reserved(3, bounce(&[])), QueueError::Place),
        (reserved(3, bounce(&[0])), QueueError::Place),
        (reserved(3, bounce(&[2, 1])), QueueError::Place),
        (reserved(3, bounce(&[2, 2])), QueueError::Place),
        (reserved(1, bounce(&[2])), QueueError::Report),
        (reserved(3, one_day), QueueError::Report),
        (Fact::Stored([1; 16]), QueueError::Report),
        (Fact::Stored([3; 16]), QueueError::Report),
        (Fact::Ended(End::Delivered), QueueError::End),
        (Fact::Ended(End::Undelivered), QueueError::End),
    ];
    for (fact, error) in table {
        let mut queue = before.clone();
        assert_eq!(queue.apply(&fact), Err(error), "fact: {fact:?}");
        assert_eq!(queue, before, "fact: {fact:?}");
    }
    Ok(())
}

/// Row S3: a parcel that is damaged. Nobody knows the outcome, so nothing is sent again.
#[test]
fn a_lost_message_is_never_tried_again() -> Result<(), QueueError> {
    let lost = Fact::Ended(End::Lost);
    let unanswered = attempted(min(0), &[(0, Outcome::Unanswered)]);
    let mut queue = restart(1, LONG, &[unanswered.clone(), lost.clone()])?;
    for age in [min(0), min(2), min(5 * DAY), LONG, Duration::MAX] {
        assert_eq!(queue.step(age), QueueStep::Ended(End::Lost));
    }
    assert_eq!(queue.apply(&unanswered), Err(QueueError::End));

    // An outcome that is known is not forgotten.
    let mut queue = restart(1, LONG, &[attempted(min(0), &[(0, DELIVERED)])])?;
    assert_eq!(queue.apply(&lost), Err(QueueError::End));
    queue.apply(&Fact::Ended(End::Delivered))?;
    assert_eq!(queue.step(LONG), QueueStep::Ended(End::Delivered));
    Ok(())
}

/// The edge's disk, the servers and the spool, for the walk.
#[derive(Clone, Debug)]
struct World {
    age: Duration,
    journal: Vec<Fact>,
    /// Which recipients have a copy.
    received: Vec<bool>,
    /// What the vault keeps: the first report under each id.
    spool: Vec<([u8; 16], Report)>,
    /// Whether the edge has been off for five minutes. Once in a walk.
    was_off: bool,
}

impl World {
    fn recorded(&self, place: u8) -> bool {
        self.journal.iter().any(|fact| {
            matches!(fact, Fact::Attempted { results, .. }
                if results.iter().any(|(at, outcome)| *at == place && *outcome == DELIVERED))
        })
    }

    fn with(&self, fact: Fact) -> Self {
        let mut next = self.clone();
        next.journal.push(fact);
        next
    }

    /// The edge stops with what is on its disk, and starts at once or five minutes later.
    fn stopped(self) -> Vec<Self> {
        let mut later = self.clone();
        later.age += min(5);
        later.was_off = true;
        if self.was_off {
            vec![self]
        } else {
            vec![self, later]
        }
    }

    /// Every way in which one transaction with these recipients can end. It takes a minute.
    fn attempts(&self, tried: &[u8]) -> Vec<Self> {
        // What the recipient gets and what the edge hears.
        let events = [
            (true, DELIVERED),
            (false, FAILED),
            (false, DEFERRED),
            (true, Outcome::Unanswered),
            (false, Outcome::Unanswered),
        ];
        let mut ends = vec![(self.clone(), Vec::new())];
        for place in tried {
            ends = ends
                .iter()
                .flat_map(|(world, results)| {
                    events.map(|(copy, outcome)| {
                        let mut world = world.clone();
                        world.received[usize::from(*place)] |= copy;
                        let mut results: Vec<(u8, Outcome)> = results.clone();
                        results.push((*place, outcome));
                        (world, results)
                    })
                })
                .collect();
        }
        ends.into_iter()
            .flat_map(|(mut world, results)| {
                // E1, E3 and E4: the edge stops before the results are synced.
                let mut next = world.clone().stopped();
                world.age += min(1);
                next.push(world.with(attempted(world.age, &results)));
                next
            })
            .collect()
    }

    fn check_end(&self, end: End, key_ends: Duration) {
        assert!(self.age < key_ends, "ended after its key: {self:?}");
        let mut bounced = Vec::new();
        let mut notices = Vec::new();
        for (_, report) in &self.spool {
            match report {
                Report::Bounce(places) => bounced.extend(places.iter().copied()),
                Report::Delay(notice) => notices.push(*notice),
            }
        }
        bounced.sort_unstable();
        let undelivered: Vec<u8> = (0..)
            .zip(&self.received)
            .map(|(place, _)| place)
            .filter(|place| !self.recorded(*place))
            .collect();
        assert_eq!(bounced, undelivered, "one bounce for each: {self:?}");
        let expected = if undelivered.is_empty() {
            assert!(self.received.iter().all(|copy| *copy), "no copy: {self:?}");
            End::Delivered
        } else {
            End::Undelivered
        };
        assert_eq!(end, expected, "{self:?}");
        assert!(
            [
                &[][..],
                &[DelayNotice::OneDay],
                &[DelayNotice::OneDay, DelayNotice::ThreeDays]
            ]
            .contains(&notices.as_slice()),
            "notices: {self:?}"
        );
    }
}

/// More than any walk can need: the largest had 47,676 states before the mark of an attempt without an answer, and
/// that mark can at most double them for each of three recipients. A queue that never ends fails here, not hangs.
const MOST_STATES: usize = 400_000;

/// Goes through every order of events for one message, with a stop of the edge at each step, and gives the
/// number of different states and of ends. The queue is made from the journal at every step, so a stop right
/// after a sync is in every line.
fn walk(domains: &[u8], key_ends: Duration) -> Result<(usize, usize), QueueError> {
    let recipients = u8::try_from(domains.len()).unwrap_or(u8::MAX);
    let queue_ends = key_ends.saturating_sub(min(60)).min(min(5 * DAY));
    let mut seen = HashSet::new();
    let mut ends = 0;
    let mut open = vec![World {
        age: min(0),
        journal: Vec::new(),
        received: vec![false; domains.len()],
        spool: Vec::new(),
        was_off: false,
    }];
    while let Some(mut world) = open.pop() {
        let queue = restart(recipients, key_ends, &world.journal)?;
        let state = format!(
            "{queue:?} {:?} {:?} {:?} {}",
            world.age, world.received, world.spool, world.was_off
        );
        if !seen.insert(state) {
            continue;
        }
        assert!(
            seen.len() <= MOST_STATES,
            "the walk does not end: {world:?}"
        );
        match queue.step(world.age) {
            QueueStep::Attempt(due) => {
                assert!(world.age < queue_ends, "tried after the end: {world:?}");
                assert!(
                    !due.iter().any(|place| world.recorded(*place)),
                    "tried after a success: {world:?}"
                );
                let tried = of_one_domain(&due, domains);
                assert!(!tried.is_empty(), "{world:?}");
                open.extend(world.attempts(&tried));
            }
            QueueStep::Reserve(report) => {
                let ids = world
                    .journal
                    .iter()
                    .filter(|fact| matches!(fact, Fact::Reserved { .. }))
                    .count();
                open.push(world.with(reserved(u8::try_from(ids).unwrap_or(u8::MAX), report)));
            }
            QueueStep::Report { id, report } => {
                match world.spool.iter().find(|(known, _)| *known == id) {
                    Some((_, kept)) => assert_eq!(*kept, report, "one id, two texts: {world:?}"),
                    None => world.spool.push((id, report)),
                }
                open.push(world.with(Fact::Stored(id)));
                // E6: the edge stops before it is synced.
                open.extend(world.stopped());
            }
            QueueStep::Record(fact) => open.push(world.with(fact)),
            QueueStep::WaitUntil(until) => {
                assert!(until > world.age && until <= queue_ends, "{world:?}");
                world.age = until;
                open.push(world);
            }
            QueueStep::Ended(end) => {
                world.check_end(end, key_ends);
                ends += 1;
            }
        }
    }
    Ok((seen.len(), ends))
}

/// Tests 2 and 3 of SCR-005, the edge's side: up to three recipients in two domains, with a key that leaves the
/// queue ten minutes.
#[test]
fn every_order_of_events_ends_well() -> Result<(), QueueError> {
    for domains in [&[0][..], &[0, 0], &[0, 1], &[0, 1, 0]] {
        let (states, ends) = walk(domains, min(70))?;
        println!("domains {domains:?}: {states} states, {ends} ends");
        assert!(ends > 1, "domains: {domains:?}");
    }
    Ok(())
}

/// The same for the whole five days, with both notices.
#[test]
fn every_order_of_events_over_five_days_ends_well() -> Result<(), QueueError> {
    let (states, ends) = walk(&[0], LONG)?;
    println!("five days: {states} states, {ends} ends");
    assert!(ends > 1);
    Ok(())
}
