use inkfold_classify::{JunkThreshold, ThresholdOutOfRange, Verdict, verdict};

#[test]
fn the_default_threshold_is_6() {
    assert_eq!(JunkThreshold::new(6), Ok(JunkThreshold::DEFAULT));
}

#[test]
fn a_threshold_outside_4_to_10_is_an_error() {
    for points in [0, 3, 11, u64::MAX] {
        assert_eq!(JunkThreshold::new(points), Err(ThresholdOutOfRange));
    }
    assert_eq!(
        ThresholdOutOfRange.to_string(),
        "a junk threshold is from 4 to 10"
    );
}

#[test]
fn a_score_at_a_level_reaches_it() {
    for (threshold, score, expected) in [
        (4, 0, Verdict::Inbox),
        (4, 3, Verdict::Inbox),
        (4, 4, Verdict::Junk),
        (4, 5, Verdict::Junk),
        (6, 5, Verdict::Inbox),
        (6, 6, Verdict::Junk),
        (6, 7, Verdict::Junk),
        (10, 9, Verdict::Inbox),
        (10, 10, Verdict::Junk),
        (10, 11, Verdict::Junk),
        // The reject level is the same for every account.
        (4, 14, Verdict::Junk),
        (4, 15, Verdict::Reject),
        (10, 14, Verdict::Junk),
        (10, 15, Verdict::Reject),
        (10, 16, Verdict::Reject),
        (10, u64::MAX, Verdict::Reject),
    ] {
        let junk = JunkThreshold::new(threshold).expect("within 4 to 10");
        assert_eq!(verdict(score, junk), expected, "{score} at {threshold}");
    }
}
