//! The order of the frames (SCR-107, R2, rules 2 to 4).

use inkfold_evp::{
    Budget, FrameError, LARGEST_STAGED, MOST_READ_BACKS, STAGING_BUDGET, SpoolToStaging, Stage,
    Staged, StagingOrder, StagingToSpool, Verdict,
};

fn stage(bytes: &[u8]) -> StagingToSpool<'_> {
    StagingToSpool::Stage(Stage { bytes })
}

/// The grammar, written out: full `Stage`s, at most one shorter one, then `ReadBack`s; at least one `Stage`
/// before the first `ReadBack`.
fn in_order(frames: &[usize]) -> bool {
    let full = frames.iter().take_while(|frame| **frame == 0).count();
    let short = usize::from(frames.get(full) == Some(&1));
    let rest = &frames[full + short..];
    rest.iter().all(|frame| *frame == 2) && (rest.is_empty() || full + short > 0)
}

#[test]
fn inv_5_every_order_of_frames() {
    let full = vec![0x55; 65_536];
    let frames = [stage(&full), stage(&full[1..]), StagingToSpool::ReadBack];
    // Each sequence of five is a number with five digits of base 3; its prefixes are the shorter ones.
    for number in 0..243_usize {
        let sequence: Vec<_> = (0..5)
            .map(|place| number / 3_usize.pow(place) % 3)
            .collect();
        let mut order = StagingOrder::new();
        for end in 1..=5 {
            let due = if in_order(&sequence[..end]) {
                Verdict::GoOn
            } else {
                Verdict::Close
            };
            assert!(
                order.next(&frames[sequence[end - 1]]) == due,
                "{sequence:?} {end}"
            );
        }
    }
    a_file_of_52441616_bytes_and_not_one_more();
    the_101_read_backs_and_not_102();
}

/// 800 full frames are 52,428,800 bytes; 12,816 more make the largest file.
fn all_full_frames(full: &[u8]) -> StagingOrder {
    let mut order = StagingOrder::new();
    for _ in 0..800 {
        assert!(order.next(&stage(full)) == Verdict::GoOn);
    }
    order
}

fn a_file_of_52441616_bytes_and_not_one_more() {
    let full = vec![0x55; 65_536];
    assert_eq!(LARGEST_STAGED, 52_441_616);
    assert!(all_full_frames(&full).next(&stage(&full[..12_816])) == Verdict::GoOn);
    assert!(all_full_frames(&full).next(&stage(&full[..12_817])) == Verdict::Close);
    assert!(all_full_frames(&full).next(&stage(&full)) == Verdict::Close);
}

fn the_101_read_backs_and_not_102() {
    let mut order = StagingOrder::new();
    assert!(order.next(&stage(&[0xaa])) == Verdict::GoOn);
    assert_eq!(MOST_READ_BACKS, 101);
    for number in 1..=101 {
        assert!(
            order.next(&StagingToSpool::ReadBack) == Verdict::GoOn,
            "{number}"
        );
    }
    assert!(order.next(&StagingToSpool::ReadBack) == Verdict::Close);
    assert!(order.next(&StagingToSpool::ReadBack) == Verdict::Close);
}

/// The largest file, all its `ReadBack`s and one more frame of the largest size fit the budget, and not a byte
/// less would: the order, and never the budget, decides.
#[test]
fn inv_5_the_budget_of_a_staging_connection() {
    let full = vec![0x55; 65_536];
    let write = |frame: StagingToSpool| {
        let mut bytes = Vec::new();
        assert_eq!(frame.write(&mut bytes), Ok(()));
        bytes
    };
    let (whole, rest) = (write(stage(&full)), write(stage(&full[..12_816])));
    let read_back = write(StagingToSpool::ReadBack);
    let mut frames = vec![&whole; 800];
    frames.push(&rest);
    frames.extend([&read_back; 101]);
    frames.push(&whole);

    assert_eq!(STAGING_BUDGET, 52_514_072);
    let mut budget = Budget::new(52_514_072);
    for frame in &frames {
        assert!(StagingToSpool::read(frame, &mut budget).is_ok_and(|read| read.is_some()));
    }
    assert_eq!(budget.remaining(), 0);
    let mut budget = Budget::new(52_514_071);
    let last = frames
        .iter()
        .map(|frame| StagingToSpool::read(frame, &mut budget).err())
        .last();
    assert_eq!(last, Some(Some(FrameError::OverBudget)));
}

/// The session's reader charges its `Budget` as the other reader does, and leaves it unchanged while it needs more
/// bytes.
#[test]
fn inv_5_the_budget_of_an_answer() {
    let mut frame = Vec::new();
    let staged = SpoolToStaging::Staged(Staged { bytes: &[0x55; 10] });
    assert_eq!(staged.write(&mut frame), Ok(()));
    let mut budget = Budget::new(frame.len());
    for cut in 0..frame.len() {
        let read = SpoolToStaging::read(&frame[..cut], &mut budget);
        assert!(read.is_ok_and(|read| read.is_none()));
        assert_eq!(budget.remaining(), frame.len());
    }
    assert!(SpoolToStaging::read(&frame, &mut budget).is_ok_and(|read| read.is_some()));
    assert_eq!(budget.remaining(), 0);
    let read = SpoolToStaging::read(&frame, &mut Budget::new(frame.len() - 1));
    assert_eq!(read.err(), Some(FrameError::OverBudget));
}
