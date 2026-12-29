#![forbid(unsafe_code)]
//! How much does this message look like junk? (Spec B4, B5.1.)
//!
//! [`classify`] adds up the points of the rules that fire on the [`Facts`] of a message. [`verdict`] then
//! judges that score once for each account, because each may have its own junk threshold.
//!
//! The crate does no I/O and holds no weight: the caller gives the facts, the points and the [`Budget`].
//! There are only rules so far. The text of a message is card part T11b.

mod facts;
mod rules;
mod verdict;

pub use facts::{
    Arc, BlockList, Content, Dkim, Dmarc, Facts, FileName, HeaderCounts, Leaf, Macros, Policy, Spf,
};
pub use rules::{Budget, Outcome, Reason, classify};
pub use verdict::{JunkThreshold, ThresholdOutOfRange, Verdict, verdict};
