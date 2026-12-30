#![forbid(unsafe_code)]
//! Admin methods; system scope only (spec B4). Who may call which administration method, and whom the
//! call may act on (B5.10, SCR-073), and the handlers of the methods that change no device (T34b; T35a has the rest).
//!
//! No log line. The only I/O is that of `system.db`, through [`inkfold_tenancy::system::AdminScope`].

mod handlers;
mod method;
mod table;

pub use handlers::{Limits, handle};
pub use method::AdminMethod;
pub use table::{ADMIN_TABLE, Allowed, Reach, Refusal, judge, reaches};
