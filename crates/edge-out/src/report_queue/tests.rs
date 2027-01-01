use std::{fs, path::PathBuf};

use super::{Failure, Receipt, Step, dispatch, dispatch_for};
use crate::report::{self, Date, Header, Terminal};
use inkfold_mta::queue::{End, Fact, Outcome, Queue, QueueStep, Report};
use inkfold_mta::store::{self, Error, Id, Limits, Line, Store, Submit};
use std::time::Duration;

const SUBMISSION: Id = Id {
    submission: [1; 16],
    account: [2; 16],
};
const DELIVERY: [u8; 16] = [3; 16];
const LIMITS: Limits = Limits {
    parcel_bytes: 1024,
    account_parcel_bytes: 1024,
    account_journals: 1,
    journal_bytes: 1024,
    entries: 8,
    lines: 32,
};
const START: u64 = 100;
const KEY_ENDS: u64 = START + 21 * 86_400;
const AGE: Duration = Duration::from_secs(15);

struct Fixture(PathBuf);

impl Fixture {
    fn new(name: &str, limits: Limits) -> (Self, Store, Queue) {
        let root =
            Self(std::env::temp_dir().join(format!("inkfold-t24d2-{}-{name}", std::process::id())));
        fs::create_dir(&root.0).unwrap();
        store::create(&root.0, [4; 16]).unwrap();
        let (store, _) = Store::open(&root.0, limits, START).unwrap();
        store
            .begin(&Submit {
                id: SUBMISSION,
                key_id: [5; 32],
                size: 1,
            })
            .unwrap()
            .write(b"x")
            .unwrap()
            .finish()
            .unwrap()
            .commit(1, KEY_ENDS, START)
            .unwrap();
        let queue = Queue::new(1, Duration::from_secs(KEY_ENDS - START)).unwrap();
        (root, store, queue)
    }

    fn reopen(&self) -> (Store, Queue, Vec<Fact>) {
        let (store, mut found) = Store::open(&self.0, LIMITS, START).unwrap();
        assert_eq!(found.waiting.len(), 1);
        let waiting = found.waiting.pop().unwrap();
        assert_eq!(waiting.head.name.id, SUBMISSION);
        let mut rebuilt = Queue::new(
            waiting.head.recipients,
            Duration::from_secs(waiting.head.key_ends - waiting.head.accepted),
        )
        .unwrap();
        for fact in &waiting.facts {
            rebuilt.apply(fact).unwrap();
        }
        (store, rebuilt, waiting.facts)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).ok();
    }
}

fn add_outcome(store: &Store, queue: &mut Queue, age: Duration, outcome: Outcome) {
    let line = Line::Fact(Fact::Attempted {
        ended: age,
        results: vec![(0, outcome)],
    });
    let Line::Fact(synced) = store.append(&SUBMISSION, &line).unwrap() else {
        panic!("not a fact")
    };
    queue.apply(&synced).unwrap();
}

fn reserve(store: &Store, queue: &mut Queue) {
    assert_eq!(
        dispatch(
            queue,
            AGE,
            || DELIVERY,
            |line| store.append(&SUBMISSION, line),
            |_, _| panic!("handoff during reservation")
        ),
        Ok(Step::Reserved)
    );
}

fn no_new_id() -> [u8; 16] {
    panic!("a new delivery id was allocated")
}

#[test]
fn uncertain_reserve_reopens_before_starting_any_handoff() {
    for (committed, name) in [(false, "reserve-before"), (true, "reserve-after")] {
        let (fixture, store, mut queue) = Fixture::new(name, LIMITS);
        add_outcome(&store, &mut queue, AGE, Outcome::Failed(Some(550)));
        assert_eq!(
            dispatch(
                &mut queue,
                AGE,
                || DELIVERY,
                |line| {
                    if committed {
                        store.append(&SUBMISSION, line).unwrap();
                    }
                    Err(Error::Stopped)
                },
                |_, _| panic!("sent before returning synced reservation")
            ),
            Err(Failure::Reopen)
        );
        assert!(matches!(queue.step(AGE), QueueStep::Reserve(_)));
        drop(store);
        let (opened, rebuilt, facts) = fixture.reopen();
        assert_eq!(
            facts
                .iter()
                .any(|fact| matches!(fact, Fact::Reserved { id, .. } if id == &DELIVERY)),
            committed
        );
        match rebuilt.step(AGE) {
            QueueStep::Reserve(_) => assert!(!committed),
            QueueStep::Report { id, .. } => assert_eq!(id, DELIVERY),
            step => panic!("unexpected step: {step:?}"),
        }
        drop(opened);
    }
}

#[test]
fn refused_ambiguous_and_name_in_use_keep_the_same_reservation() {
    let (fixture, store, mut queue) = Fixture::new("handoff", LIMITS);
    add_outcome(&store, &mut queue, AGE, Outcome::Failed(Some(550)));
    reserve(&store, &mut queue);
    drop(store);
    let (store, mut queue, facts) = fixture.reopen();
    assert!(matches!(facts.last(), Some(Fact::Reserved { id, .. }) if id == &DELIVERY));
    let mut rendered = Vec::new();
    for (token, receipt) in [
        Receipt::Retry,
        Receipt::Ambiguous,
        Receipt::NameInUse,
        Receipt::Refused,
        Receipt::Stored,
    ]
    .into_iter()
    .enumerate()
    {
        let step = dispatch(
            &mut queue,
            AGE,
            no_new_id,
            |line| {
                assert_eq!(receipt, Receipt::Stored);
                store.append(&SUBMISSION, line)
            },
            |id, report| {
                assert_eq!(id, DELIVERY);
                assert_eq!(report, &Report::Bounce(vec![0]));
                let header = Header {
                    host: "edge.example",
                    postmaster: "postmaster@edge.example",
                    return_to: "sender@example.test",
                    date: Date {
                        year: 2027,
                        month: 1,
                        day: 1,
                        hour: 12,
                        minute: 0,
                        second: 0,
                    },
                    message_id: [u8::try_from(token).unwrap(); 16],
                };
                rendered.push(
                    report::render(
                        &header,
                        report::Report::Terminal(&[("first@example.test", Terminal::Failed)]),
                    )
                    .unwrap(),
                );
                receipt
            },
        );
        assert_eq!(step, Ok(Step::Handoff(receipt)));
        if receipt != Receipt::Stored {
            assert_eq!(
                queue.step(AGE),
                QueueStep::Report {
                    id: DELIVERY,
                    report: Report::Bounce(vec![0])
                }
            );
            assert_eq!(
                store.answer(&SUBMISSION).unwrap(),
                store::Answer::Accepted(1)
            );
            assert_eq!(
                queue.step(Duration::from_secs(KEY_ENDS - START)),
                QueueStep::Record(Fact::Ended(End::Lost))
            );
        }
    }
    assert!(rendered.windows(2).all(|pair| pair[0] != pair[1]));
    assert_eq!(
        queue.step(AGE),
        QueueStep::Record(Fact::Ended(End::Undelivered))
    );
    drop(store);
    let (_, replayed, facts) = fixture.reopen();
    assert_eq!(
        facts
            .iter()
            .filter(|fact| **fact == Fact::Stored(DELIVERY))
            .count(),
        1
    );
    assert_eq!(
        replayed.step(AGE),
        QueueStep::Record(Fact::Ended(End::Undelivered))
    );
}

#[test]
fn uncertain_stored_append_replays_the_durable_result_before_deciding_to_resend() {
    for (committed, name) in [(false, "stored-before"), (true, "stored-after")] {
        let (fixture, store, mut queue) = Fixture::new(name, LIMITS);
        add_outcome(&store, &mut queue, AGE, Outcome::Failed(Some(550)));
        reserve(&store, &mut queue);
        assert_eq!(
            dispatch(
                &mut queue,
                AGE,
                no_new_id,
                |line| {
                    assert_eq!(line, &Line::Fact(Fact::Stored(DELIVERY)));
                    if committed {
                        store.append(&SUBMISSION, line).unwrap();
                    }
                    Err(Error::Stopped)
                },
                |id, _| {
                    assert_eq!(id, DELIVERY);
                    Receipt::Stored
                }
            ),
            Err(Failure::Reopen)
        );
        assert!(matches!(queue.step(AGE), QueueStep::Report { .. }));
        drop(store);
        let (opened, mut rebuilt, facts) = fixture.reopen();
        assert_eq!(facts.contains(&Fact::Stored(DELIVERY)), committed);
        if committed {
            assert_eq!(
                dispatch(
                    &mut rebuilt,
                    AGE,
                    no_new_id,
                    |_| panic!("wrote another report fact"),
                    |_, _| panic!("resent a settled bounce")
                ),
                Ok(Step::Other(QueueStep::Record(Fact::Ended(
                    End::Undelivered
                ))))
            );
        } else {
            assert_eq!(
                dispatch(
                    &mut rebuilt,
                    AGE,
                    no_new_id,
                    |line| opened.append(&SUBMISSION, line),
                    |id, _| {
                        assert_eq!(id, DELIVERY);
                        Receipt::Stored
                    }
                ),
                Ok(Step::Handoff(Receipt::Stored))
            );
        }
    }
}

#[test]
fn journal_full_stays_distinct_at_reserve_and_stored() {
    for (lines, name) in [(4, "full-reserve"), (5, "full-stored")] {
        let (_fixture, store, mut queue) = Fixture::new(name, Limits { lines, ..LIMITS });
        add_outcome(&store, &mut queue, AGE, Outcome::Failed(Some(550)));
        if lines == 5 {
            reserve(&store, &mut queue);
        }
        let before = queue.step(AGE);
        assert_eq!(
            dispatch(
                &mut queue,
                AGE,
                || DELIVERY,
                |line| store.append(&SUBMISSION, line),
                |id, _| {
                    assert_eq!(lines, 5);
                    assert_eq!(id, DELIVERY);
                    Receipt::Stored
                }
            ),
            Err(Failure::JournalFull)
        );
        assert_eq!(queue.step(AGE), before);
        let lost = Line::Fact(Fact::Ended(End::Lost));
        assert_eq!(store.append(&SUBMISSION, &lost).unwrap(), lost);
    }
}

#[test]
fn obsolete_delay_is_passed_back_as_the_existing_queue_end_step() {
    let (_fixture, store, mut queue) = Fixture::new("delay", LIMITS);
    let day = Duration::from_hours(24);
    add_outcome(
        &store,
        &mut queue,
        day.checked_sub(Duration::from_secs(1)).unwrap(),
        Outcome::Deferred(None),
    );
    assert_eq!(
        dispatch(
            &mut queue,
            day,
            || DELIVERY,
            |line| store.append(&SUBMISSION, line),
            |_, _| panic!("sent during reservation")
        ),
        Ok(Step::Reserved)
    );
    add_outcome(&store, &mut queue, day, Outcome::Delivered(250));
    assert_eq!(
        dispatch(
            &mut queue,
            day,
            no_new_id,
            |_| panic!("stored an obsolete delay"),
            |_, _| panic!("sent an obsolete delay")
        ),
        Ok(Step::Other(QueueStep::Record(Fact::Ended(End::Delivered))))
    );
}

#[test]
fn store_caller_reserves_and_settles_only_the_named_accounts_journal() {
    let (fixture, store, mut first) = Fixture::new("caller-accounts", LIMITS);
    let second_id = Id {
        account: [9; 16],
        ..SUBMISSION
    };
    store
        .begin(&Submit {
            id: second_id,
            key_id: [5; 32],
            size: 1,
        })
        .unwrap()
        .write(b"y")
        .unwrap()
        .finish()
        .unwrap()
        .commit(1, KEY_ENDS, START)
        .unwrap();
    let mut second = Queue::new(1, Duration::from_secs(KEY_ENDS - START)).unwrap();
    let failed = Line::Fact(Fact::Attempted {
        ended: AGE,
        results: vec![(0, Outcome::Failed(Some(550)))],
    });
    for (submission, queue) in [(&SUBMISSION, &mut first), (&second_id, &mut second)] {
        let Line::Fact(fact) = store.append(submission, &failed).unwrap() else {
            panic!("not a fact")
        };
        queue.apply(&fact).unwrap();
    }
    assert_eq!(
        dispatch_for(
            &store,
            &SUBMISSION,
            &mut first,
            AGE,
            || Some(DELIVERY),
            |_, _, _| { panic!("handoff during reservation") }
        ),
        Ok(Step::Reserved)
    );
    for receipt in [Receipt::NameInUse, Receipt::Ambiguous, Receipt::Stored] {
        assert_eq!(
            dispatch_for(
                &store,
                &SUBMISSION,
                &mut first,
                AGE,
                || panic!("a new delivery id was allocated"),
                |submission, id, report| {
                    assert_eq!(*submission, SUBMISSION);
                    assert_eq!(id, DELIVERY);
                    assert_eq!(report, &Report::Bounce(vec![0]));
                    receipt
                }
            ),
            Ok(Step::Handoff(receipt))
        );
    }
    assert_eq!(
        dispatch_for(
            &store,
            &second_id,
            &mut second,
            AGE,
            || None,
            |_, _, _| panic!("handoff after id refusal")
        ),
        Err(Failure::NoDeliveryId)
    );
    assert!(matches!(second.step(AGE), QueueStep::Reserve(_)));

    drop(store);
    assert_reopened_account_journals(&fixture, second_id);
}

fn assert_reopened_account_journals(fixture: &Fixture, second_id: Id) {
    let (opened, found) = Store::open(&fixture.0, LIMITS, START).unwrap();
    assert_eq!(found.waiting.len(), 2);
    let first = found
        .waiting
        .iter()
        .find(|item| item.head.name.id == SUBMISSION)
        .unwrap();
    let second = found
        .waiting
        .iter()
        .find(|item| item.head.name.id == second_id)
        .unwrap();
    assert!(matches!(
        first.facts.as_slice(),
        [Fact::Attempted { .. }, Fact::Reserved { id, .. }, Fact::Stored(stored)]
        if *id == DELIVERY && *stored == DELIVERY
    ));
    assert!(matches!(second.facts.as_slice(), [Fact::Attempted { .. }]));
    let mut rebuilt = Queue::new(1, Duration::from_secs(KEY_ENDS - START)).unwrap();
    for fact in &first.facts {
        rebuilt.apply(fact).unwrap();
    }
    assert_eq!(
        dispatch_for(
            &opened,
            &SUBMISSION,
            &mut rebuilt,
            AGE,
            || panic!("allocated a delivery id after settlement"),
            |_, _, _| panic!("resent an already settled report")
        ),
        Ok(Step::Other(QueueStep::Record(Fact::Ended(
            End::Undelivered
        ))))
    );
}
