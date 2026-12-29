#![forbid(unsafe_code)]
//! JMAP handlers and the authorisation table (spec B4). So far: the door every method call goes through.
//!
//! [`serve`] reads a request, makes every check that does not depend on the method, and hands each allowed call
//! to the handlers. The order of the checks is that of SCR-060, decision 3, and SCR-061, 1.7. HTTP, the Session
//! object and the handlers are not here yet.
//!
//! [`changes_since`] calculates one page of `/changes` from rows of the change log.

mod changes;
mod door;
mod method;

pub use changes::{Changes, ChangesError, LogRow, LogView, changes_since};
pub use door::{AllowedCall, Caller, DeviceStanding, Handlers, RequestRefusal, Role, serve};
pub use method::Method;
