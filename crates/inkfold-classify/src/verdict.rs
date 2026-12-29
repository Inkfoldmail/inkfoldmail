use std::fmt;

/// The score at which a message is at the reject level, for every account (spec B5.1).
const REJECT: u64 = 15;

/// The score at which an account's mail is junk: 4 to 10 (spec B5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JunkThreshold(u64);

impl JunkThreshold {
    /// The number of spec B5.1 for an account that has none of its own.
    pub const DEFAULT: Self = Self(6);

    /// # Errors
    ///
    /// `points` is outside 4 to 10. It is not moved into the range.
    pub fn new(points: u64) -> Result<Self, ThresholdOutOfRange> {
        if (4..=10).contains(&points) {
            Ok(Self(points))
        } else {
            Err(ThresholdOutOfRange)
        }
    }
}

/// A junk threshold outside 4 to 10.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThresholdOutOfRange;

impl fmt::Display for ThresholdOutOfRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a junk threshold is from 4 to 10")
    }
}

impl std::error::Error for ThresholdOutOfRange {}

/// Where a score puts a message, for one account. What the edge then does is not decided here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Inbox,
    Junk,
    /// At the reject level, which no account can change.
    Reject,
}

/// Judges one score for one account. A score equal to a level reaches it.
#[must_use]
pub fn verdict(score: u64, junk: JunkThreshold) -> Verdict {
    if score >= REJECT {
        Verdict::Reject
    } else if score >= junk.0 {
        Verdict::Junk
    } else {
        Verdict::Inbox
    }
}
