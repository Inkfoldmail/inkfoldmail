#![forbid(unsafe_code)]
//! The only door through which a program of this project writes a log line or counts a metric.
//!
//! Mail data cannot go through it (INV-7), because the compiler refuses the call: a message and a
//! field key are constants, and a field value has a type that is [`LogSafe`]. A label value is a
//! [`LabelValue`], which is narrower still.
//!
//! ```
//! use inkfold_obs::{IpPrefix, Redacted, info};
//! # let (peer, sender) = (std::net::IpAddr::from([203, 0, 113, 77]), String::new());
//! info!("session accepted", peer = IpPrefix::from(peer), sender = Redacted::new(sender), tls = true);
//! ```
//!
//! What the types cannot see, and a reviewer must: text made `'static` at run time (`String::leak`),
//! an address turned into an integer, a false `claim_carries_no_mail_data!`, and any use of the
//! hidden module `__private` outside this crate.

mod log;
mod metrics;
mod queue;
mod refusal;
mod value;

pub use log::{SinkAlreadyInstalled, log_to};
pub use metrics::{Counter, Gauge, Histogram, Metric, MetricRefused, Registry};
pub use queue::{LogNotStarted, log_to_stderr, log_written_within};
pub use refusal::refuse;
pub use value::{IpPrefix, LabelValue, LogSafe, Redacted};

/// What the macros of this crate expand to. Not for use by hand.
#[doc(hidden)]
pub mod __private {
    /// Named through this crate, because a caller can give the name `core` to another crate.
    pub use ::core;

    pub use crate::log::{Level, event};
    pub use crate::metrics::{is_well_formed, metric};
    pub use crate::value::{Named, Render, hex};
}
