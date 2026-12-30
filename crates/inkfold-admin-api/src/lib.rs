#![forbid(unsafe_code)]
//! Admin methods; system scope only (spec B4). Who may call which administration method, and whom the
//! call may act on (B5.10, SCR-073). The handlers come with cards T34b and T35a.
//!
//! No I/O, no JSON, no log line.

mod method;
mod table;

pub use method::AdminMethod;
pub use table::{ADMIN_TABLE, Allowed, Reach, Refusal, judge, reaches};
