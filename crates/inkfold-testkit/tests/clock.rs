#![forbid(unsafe_code)]
//! What `FakeClock` promises.

use inkfold_testkit::FakeClock;
use proptest::prelude::*;
use std::time::{Duration, Instant};

/// The check that the fake shares with the real clock: two readings never go back.
fn never_goes_back(now: impl Fn() -> Duration, mut between: impl FnMut(usize)) -> bool {
    let readings: Vec<Duration> = (0..20)
        .map(|step| {
            between(step);
            now()
        })
        .collect();
    readings.is_sorted()
}

#[test]
fn it_starts_at_zero_and_moves_by_what_it_is_told_in_every_clone() {
    let clock = FakeClock::default();
    let other = clock.clone();
    assert_eq!(clock.now(), Duration::ZERO);
    clock.advance(Duration::from_millis(1500));
    other.advance(Duration::from_nanos(1));
    assert_eq!(clock.now(), Duration::new(1, 500_000_001));
    assert_eq!(other.now(), clock.now());
}

#[test]
fn a_sum_too_large_stays_at_the_largest_duration() {
    let clock = FakeClock::default();
    clock.advance(Duration::MAX.saturating_sub(Duration::from_secs(1)));
    clock.advance(Duration::from_secs(2));
    assert_eq!(clock.now(), Duration::MAX);
}

#[test]
fn the_real_clock_never_goes_back() {
    let start = Instant::now();
    assert!(never_goes_back(|| start.elapsed(), |_| {}));
}

proptest! {
    #[test]
    fn the_fake_clock_never_goes_back(steps in proptest::collection::vec(any::<Duration>(), 20)) {
        let clock = FakeClock::default();
        prop_assert!(never_goes_back(|| clock.now(), |step| clock.advance(steps[step])));
    }
}
