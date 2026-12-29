#![forbid(unsafe_code)]
//! The retry schedule of spec B5.4, in the CTO's reading (card T23, rulings 3 to 5).

use core::time::Duration;

use inkfold_mta::{DelayNotice, Item, Step, next_step};

const DAY: u64 = 1_440;
const NANO: Duration = Duration::from_nanos(1);

const fn min(minutes: u64) -> Duration {
    Duration::from_secs(minutes * 60)
}

fn just_before(age: Duration) -> Duration {
    age.saturating_sub(NANO)
}

fn item(age: Duration, attempts: u32, last_ended: Duration, sent: Option<DelayNotice>) -> Item {
    Item {
        age,
        attempts,
        last_attempt_ended: last_ended,
        last_notice: sent,
    }
}

#[test]
fn an_item_that_was_never_tried_is_due_at_once() {
    for age in [min(0), min(1), min(DAY), just_before(min(5 * DAY))] {
        assert_eq!(
            next_step(&item(age, 0, min(0), None)),
            Step::Attempt,
            "age: {age:?}"
        );
    }
}

/// Before the first attempt there is no last one, so its age says nothing.
#[test]
fn the_end_of_the_last_attempt_is_ignored_when_there_was_none() {
    assert_eq!(
        next_step(&item(min(0), 0, Duration::MAX, None)),
        Step::Attempt
    );
}

#[test]
fn each_wait_counts_from_the_end_of_the_last_attempt() {
    // Attempts that have ended, and the wait after the last of them in minutes.
    let table = [
        (1, 2),
        (2, 5),
        (3, 10),
        (4, 15),
        (5, 30),
        (6, 60),
        (7, 120),
        (8, 120),
        (65, 120),
        (u32::MAX, 120),
    ];
    let ended = min(100);
    for (attempts, wait) in table {
        let due = min(100 + wait);
        for (age, expected) in [
            (ended, Step::WaitUntil(due)),
            (just_before(due), Step::WaitUntil(due)),
            (due, Step::Attempt),
            (due + NANO, Step::Attempt),
        ] {
            assert_eq!(
                next_step(&item(age, attempts, ended, None)),
                expected,
                "attempts: {attempts}, age: {age:?}"
            );
        }
    }
}

#[test]
fn each_notice_is_due_at_its_age_and_once() {
    use DelayNotice::{OneDay, ThreeDays};
    for (at, before, notice) in [(DAY, None, OneDay), (3 * DAY, Some(OneDay), ThreeDays)] {
        let ended = min(at - 10);
        let next_attempt = Step::WaitUntil(min(at + 110));
        for (age, sent, expected) in [
            (just_before(min(at)), before, Step::WaitUntil(min(at))),
            (min(at), before, Step::Notice(notice)),
            (min(at) + NANO, before, Step::Notice(notice)),
            (min(at), Some(notice), next_attempt),
            (min(at) + NANO, Some(notice), next_attempt),
        ] {
            assert_eq!(
                next_step(&item(age, 20, ended, sent)),
                expected,
                "age: {age:?}, sent: {sent:?}"
            );
        }
    }
}

#[test]
fn the_item_expires_at_five_days_whatever_else_is_due() {
    let end = min(5 * DAY);
    let sent = Some(DelayNotice::ThreeDays);
    let ended = min(5 * DAY - 10);
    assert_eq!(
        next_step(&item(just_before(end), 65, ended, sent)),
        Step::WaitUntil(end)
    );
    for age in [end, end + NANO, Duration::MAX] {
        assert_eq!(next_step(&item(age, 65, ended, sent)), Step::Expire);
        // An attempt and both notices are due as well, and the item was never tried.
        assert_eq!(next_step(&item(age, 1, min(0), None)), Step::Expire);
        assert_eq!(next_step(&item(age, 0, min(0), None)), Step::Expire);
    }
}

#[test]
fn an_attempt_comes_before_a_notice() {
    let due = item(min(DAY), 10, min(DAY - 120), None);
    assert_eq!(next_step(&due), Step::Attempt);
}

/// Spec B5.4: "Delay DSNs at 1 and 3 days". Both are sent, the first one first.
#[test]
fn after_a_long_stop_one_attempt_is_due_and_then_each_notice_once() {
    let now = min(4 * DAY);
    let mut item = item(now, 3, min(7), None);
    assert_eq!(next_step(&item), Step::Attempt);

    item.attempts = 4;
    item.last_attempt_ended = now;
    assert_eq!(next_step(&item), Step::Notice(DelayNotice::OneDay));

    item.last_notice = Some(DelayNotice::OneDay);
    assert_eq!(next_step(&item), Step::Notice(DelayNotice::ThreeDays));

    item.last_notice = Some(DelayNotice::ThreeDays);
    assert_eq!(next_step(&item), Step::WaitUntil(now + min(15)));
}

#[test]
fn extreme_values_give_an_answer() {
    let sent = Some(DelayNotice::ThreeDays);
    // The clock was set back: the last attempt seems to end in the future.
    assert_eq!(
        next_step(&item(min(10), 1, min(20), None)),
        Step::WaitUntil(min(22))
    );
    // The next attempt would lie past the largest age.
    assert_eq!(
        next_step(&item(min(0), u32::MAX, Duration::MAX, None)),
        Step::WaitUntil(min(DAY))
    );
    assert_eq!(
        next_step(&item(min(4 * DAY), 1, Duration::MAX, sent)),
        Step::WaitUntil(min(5 * DAY))
    );
    assert_eq!(
        next_step(&item(Duration::MAX, u32::MAX, Duration::MAX, sent)),
        Step::Expire
    );
}

#[test]
fn a_walk_in_which_every_attempt_fails() {
    let mut item = item(min(0), 0, min(0), None);
    let mut attempts = Vec::new();
    let mut notices = Vec::new();
    // Far more steps than the walk needs, so that a schedule that never ends fails the test.
    for _ in 0..1_000 {
        match next_step(&item) {
            Step::Attempt => {
                attempts.push(item.age.as_secs() / 60);
                item.attempts += 1;
                item.last_attempt_ended = item.age;
            }
            Step::Notice(notice) => {
                notices.push((notice, item.age));
                item.last_notice = Some(notice);
            }
            Step::WaitUntil(age) => item.age = age,
            Step::Expire => break,
        }
    }
    assert_eq!(item.age, min(7_200));
    assert_eq!(next_step(&item), Step::Expire);
    assert_eq!(attempts[..8], [0, 2, 7, 17, 32, 62, 122, 242]);
    assert_eq!(attempts.len(), 65);
    assert_eq!(attempts.last(), Some(&7_082));
    assert_eq!(
        notices,
        [
            (DelayNotice::OneDay, min(1_440)),
            (DelayNotice::ThreeDays, min(4_320))
        ]
    );
}

#[test]
fn every_minute_and_count_gives_an_answer_and_a_wait_ends_later() {
    for age in (0..=5 * DAY + 10).map(min) {
        for attempts in 0..=70 {
            for ended in [min(0), age, age + min(1)] {
                for sent in [
                    None,
                    Some(DelayNotice::OneDay),
                    Some(DelayNotice::ThreeDays),
                ] {
                    let item = item(age, attempts, ended, sent);
                    if let Step::WaitUntil(until) = next_step(&item) {
                        assert!(until > age, "{item:?} waits until {until:?}");
                    }
                }
            }
        }
    }
}
