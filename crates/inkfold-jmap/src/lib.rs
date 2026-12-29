#![forbid(unsafe_code)]
//! JMAP handlers and the authorisation table (spec B4). So far: the door every method call goes through.
//!
//! [`call`] judges one method call and hands it to the handlers only when every check has passed. It takes
//! typed input. Reading a request, its limits and the names of errors on the wire are not here yet, so the
//! interface is provisional (card T18, part T18a2).
//!
//! [`changes_since`] calculates one page of `/changes` from rows of the change log.

mod changes;
mod door;
mod method;

pub use changes::{Changes, ChangesError, LogRow, LogView, changes_since};
pub use door::{AllowedCall, Caller, DeviceStanding, Handlers, Refusal, Role, call};
pub use method::Method;
