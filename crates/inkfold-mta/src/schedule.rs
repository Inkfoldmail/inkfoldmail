//! The retry schedule of spec B5.4, in the CTO's reading (card T23, rulings 3 to 5 and 7).

use core::time::Duration;

const ONE_DAY: Duration = minutes(24 * 60);
const THREE_DAYS: Duration = minutes(3 * 24 * 60);
const EXPIRY: Duration = minutes(5 * 24 * 60);

const fn minutes(count: u64) -> Duration {
    Duration::from_secs(count * 60)
}

/// A notice to the sender that the message is late.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DelayNotice {
    /// Due at an age of 1 day.
    OneDay,
    /// Due at an age of 3 days, and only after [`DelayNotice::OneDay`].
    ThreeDays,
}

/// What the caller knows about one queued item. What an item is, and from when its age counts, are the
/// caller's to say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Item {
    /// The age of the item now.
    pub age: Duration,
    /// How many attempts have ended without a final answer. One in which every host was skipped counts.
    pub attempts: u32,
    /// The age at which the last attempt ended. Ignored when `attempts` is 0.
    ///
    /// After the clock was set back it can lie past `age`. It is then taken as `age`, and the caller must
    /// store `age` here before it asks: with the old value kept, each call would count the wait anew.
    pub last_attempt_ended: Duration,
    /// The last delay notice that was sent.
    pub last_notice: Option<DelayNotice>,
}

/// What is due for an item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum Step {
    /// Try to deliver now.
    Attempt,
    /// Send this delay notice now, record it in [`Item::last_notice`], and ask again.
    Notice(DelayNotice),
    /// Give up now, without another attempt.
    Expire,
    /// Nothing is due before this age, which is later than [`Item::age`].
    WaitUntil(Duration),
}

/// Says what is due now, or when something is due next.
///
/// Expiry wins over everything, and an attempt comes before a notice. Missed attempts are not made up.
/// Overdue notices are each given once, the one for 1 day first.
pub fn next_step(item: &Item) -> Step {
    if item.age >= EXPIRY {
        return Step::Expire;
    }
    let next_attempt = next_attempt(item);
    if item.age >= next_attempt {
        return Step::Attempt;
    }
    let next = next_attempt.min(EXPIRY);
    let (notice, due) = match item.last_notice {
        None => (DelayNotice::OneDay, ONE_DAY),
        Some(DelayNotice::OneDay) => (DelayNotice::ThreeDays, THREE_DAYS),
        Some(DelayNotice::ThreeDays) => return Step::WaitUntil(next),
    };
    if item.age >= due {
        return Step::Notice(notice);
    }
    Step::WaitUntil(next.min(due))
}

/// The age at which the next attempt is due. The figures are waits after the end of the last attempt.
fn next_attempt(item: &Item) -> Duration {
    let wait = match item.attempts {
        0 => return Duration::ZERO,
        1 => 2,
        2 => 5,
        3 => 10,
        4 => 15,
        5 => 30,
        6 => 60,
        _ => 120,
    };
    item.last_attempt_ended
        .min(item.age)
        .saturating_add(minutes(wait))
}
