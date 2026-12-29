//! What one message may cost. The caller gives every number; the crate has no default for any.

use std::time::{Duration, Instant};

/// The budget for one message, made at `MAIL` and carried to the end of the checks after `DATA`.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// DNS queries, for SPF, keys and every DMARC walk together.
    pub queries: usize,
    /// Signatures: every `DKIM-Signature`, then every `ARC-Seal` and `ARC-Message-Signature`.
    pub signatures: usize,
    /// Time for one DNS query, retries included. The [`Resolver`](crate::Resolver) enforces it.
    pub query_time: Duration,
    /// Time for all checks of the message. It is looked at between queries only, so it can overshoot by
    /// one query. The time in which the message arrives does not count.
    pub total_time: Duration,
    /// Bytes of one DNS answer.
    pub answer_bytes: usize,
    /// Records in one DNS answer.
    pub answer_records: usize,
    /// All DNS answers of the message together, SPF included, in bytes. Each counts for about what it holds, read and unread:
    /// its data, and 96 for each record and for each space, `%` and `,` in a TXT record.
    pub all_answers: usize,
    /// Bytes of the header block, with the empty line that ends it.
    pub header_bytes: usize,
    /// Bytes of all `From` fields together, names included.
    pub from_bytes: usize,
}

/// What a message did cost. An amount past its limit is not counted: it was not used.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Used {
    pub queries: usize,
    pub signatures: usize,
    pub time: Duration,
    /// The largest DNS answer.
    pub answer_bytes: usize,
    /// The most records in one DNS answer.
    pub answer_records: usize,
    /// All DNS answers that were kept, as [`Limits::all_answers`] counts them.
    pub all_answers: usize,
    pub header_bytes: usize,
    pub from_bytes: usize,
}

/// The budget for writing one header field, or for looking through one header block.
#[derive(Clone, Copy, Debug)]
pub struct TextLimits {
    /// Bytes written, or bytes read from `Authentication-Results` fields.
    pub bytes: usize,
    /// Results written, or `Authentication-Results` fields read.
    pub items: usize,
    /// Nested comments.
    pub depth: usize,
}

/// Why a check did not finish.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    /// The time for all checks was over.
    Time,
    /// A DNS query had no usable answer.
    NoAnswer,
    /// The DNS queries were used up.
    Queries,
    /// A DNS answer had too many bytes or records, or all answers together were too large.
    AnswerSize,
    /// The signatures were used up.
    Signatures,
    /// The header block was too long.
    HeaderBytes,
    /// The `From` fields were too long.
    FromBytes,
    /// The library did something this crate does not expect. A defect, never the sender's doing.
    Internal,
}

impl Stop {
    /// Whether the header says `temperror` for it, and not `permerror`.
    pub(crate) fn is_time(self) -> bool {
        matches!(self, Self::Time | Self::NoAnswer)
    }
}

/// A clock that never goes back.
pub trait Clock: Send + Sync {
    /// The time since a fixed moment.
    fn now(&self) -> Duration;
}

/// The clock of the operating system.
pub struct MonotonicClock(Instant);

impl MonotonicClock {
    #[must_use]
    pub fn new() -> Self {
        Self(Instant::now())
    }
}

impl Default for MonotonicClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for MonotonicClock {
    fn now(&self) -> Duration {
        self.0.elapsed()
    }
}
