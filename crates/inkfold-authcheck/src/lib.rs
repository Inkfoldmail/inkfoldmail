#![forbid(unsafe_code)]
//! SPF, DKIM, ARC and DMARC (RFC 9989) results for the edge (spec B4, B5.1).
//!
//! The crate says who really sent a message. It never accepts, refuses or scores one. Four operations:
//! [`Checker::check_envelope`] at `MAIL`, [`Checker::start_message`] after `DATA`, [`write_header`] and
//! [`find_own_headers`].
//!
//! Nothing incomplete is a pass: a check that a cap, a time limit or a missing DNS answer ended is
//! reported as `Stopped`, whatever the library made of it.

mod authres;
mod budget;
mod checker;
mod dns;
mod fields;
mod hickory;
mod keys;
mod message;
mod render;
mod results;
mod seam;
mod spf;
mod tags;

#[cfg(test)]
mod tests;

pub use authres::{Found, find_own_headers};
pub use budget::{Clock, Limits, MonotonicClock, Stop, TextLimits, Used};
pub use checker::{Checker, Envelope, EnvelopeCheck, SelfTestFailed};
pub use dns::{Answer, Question, Records, Resolver};
pub use hickory::{HickoryResolver, ResolverUnusable};
pub use message::MessageCheck;
pub use render::{HeaderRefused, write_header};
pub use results::{
    Arc, Dkim, DkimResult, Dmarc, DmarcResult, HeaderCounts, Name, Policy, Results, Spf, SpfResult,
};
