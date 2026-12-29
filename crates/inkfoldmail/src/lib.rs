#![forbid(unsafe_code)]
//! `inkfoldmail doctor` (spec B5.12, task card T44a): is the DNS of one domain and one edge right?
//!
//! Three steps: [`parse`] makes [`Options`] of the arguments, [`gather`] asks DNS for the [`Facts`], and
//! [`judge`] makes one [`Line`] for each check. Only `gather` asks anything. A fact that is missing is a
//! value, so that a check that was not made cannot look like one that passed.

mod facts;
mod options;
mod report;

#[cfg(test)]
mod tests;

pub use facts::{Fact, Facts, Missing, RETRIES, TRY_TIME, gather};
pub use options::{Command, DomainName, Options, WrongCommandLine, parse};
pub use report::{ALL, Check, Line, Outcome, exit_code, judge, write_report};
