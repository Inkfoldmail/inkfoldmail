//! The waits of the link: 5 s, doubling, at most 10 minutes.

use core::time::Duration;

use inkfold_evp::Backoff;

#[test]
fn the_first_attempt_waits_for_nothing() {
    assert_eq!(Backoff::default().wait(), Duration::ZERO);
}

#[test]
fn the_waits_double_from_5_seconds_and_stop_at_10_minutes() {
    let mut link = Backoff::default();
    for seconds in [5, 10, 20, 40, 80, 160, 320, 600, 600, 600] {
        link.failed();
        assert_eq!(link.wait(), Duration::from_secs(seconds));
    }
}

#[test]
fn after_a_success_nothing_has_failed_and_the_waits_start_again_at_5_seconds() {
    let mut link = Backoff::default();
    for _ in 0..9 {
        link.failed();
    }
    link.succeeded();
    assert_eq!(link.wait(), Duration::ZERO);
    link.failed();
    assert_eq!(link.wait(), Duration::from_secs(5));
}

/// Spec B10.3, "a 3-day vault outage": every attempt fails at once, the first at time 0.
#[test]
fn a_3_day_outage_takes_438_attempts() {
    let mut link = Backoff::default();
    let mut now = Duration::ZERO;
    let mut attempts = Vec::new();
    while now <= Duration::from_hours(72) {
        attempts.push(now.as_secs());
        assert!(attempts.len() <= 438, "too many attempts");
        link.failed();
        now += link.wait();
    }
    assert_eq!(attempts.len(), 438);
    assert_eq!(attempts[..8], [0, 5, 15, 35, 75, 155, 315, 635]);
    assert!(attempts[7..].windows(2).all(|two| two[1] - two[0] == 600));
}
