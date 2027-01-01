#![forbid(unsafe_code)]
//! JMAP handlers and the authorisation table (spec B4). So far: the door every method call goes through.
//!
//! [`serve`] reads a request, makes every check that does not depend on the method, and hands each allowed call
//! to the handlers; [`read_request`] and [`run_request`] are its two halves. The order of the checks is that of
//! SCR-060, decision 3, and SCR-061, 1.7. HTTP is not here. [`HANDLERS`] is the table of the methods that are
//! built.
//!
//! [`session()`] writes the Session object. What it shows and what `using` may name both come from one [`Served`].
//!
//! [`changes_since`] calculates one page of `/changes` from rows of the change log. The methods of mail read and
//! answer in the module `mail`.

mod changes;
mod devices;
mod door;
mod handlers;
mod keys;
mod mail;
mod method;
mod push;
mod session;
pub mod submission;

pub use changes::{Changes, ChangesError, LogRow, LogView, changes_since};
pub use devices::{device_get, device_set};
pub use door::{
    AdminCall, AllowedCall, Caller, DeviceStanding, Handlers, ReadRequest, RequestRefusal, Role,
    read_request, run_request, serve,
};
pub use handlers::{HANDLERS, Handler, Ready, store_failed};
pub use keys::{KeySetCompleted, KeySetReady, key_get, key_set, key_set_with_completion};
pub use method::Method;
pub use push::{Full, PushPort, get as push_get, set as push_set};
pub use session::{
    BaseAddress, Capability, MAX_CONCURRENT_REQUESTS, MAX_CONCURRENT_UPLOAD, MAX_SIZE_REQUEST,
    MAX_SIZE_UPLOAD, Served, WrittenSession, session,
};
