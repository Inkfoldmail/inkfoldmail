#![forbid(unsafe_code)]
//! What every client does (SCR-067): the signed request, the calls of the API and the
//! Session. The library has no runtime, thread, socket, file or
//! screen: the app brings those through the traits [`Transport`], [`DeviceKey`], [`Store`], [`Clock`] and
//! [`AccountKeys`].
//!
//! **Dropping a future gives the request up.** A late answer then has no way in.
//!
//! Not reviewed by a cryptographer (spec B6.9).

mod calls;
mod date;
mod errors;
mod exchange;
mod memory;
mod opaque;
mod platform;
mod proof;
mod session_object;
#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod testing;

pub use calls::{
    Answers, ApiMethod, ApiRequest, CallRef, EmailChanges, Fetch, IfInState, Lost, MailboxChanges,
    Mark, NotBegun, Reread, RevokeAnswer, Sent, SetAnswer, Unfit, end, send, under_way,
};
pub use errors::{EntryError, Fault};
pub use exchange::{Answer, Call, Exchange, Name, Outcome, Refusal};
pub use memory::{MemoryHold, MemoryKey, MemoryStore};
pub use opaque::{Login, NewPassword, OpaqueError};
pub use platform::{
    AccountKeys, Clock, DeviceKey, Hold, MAX_ANSWER, Method, NoAnswer, NoSignature, NotAvailable,
    Request, Response, Store, StoreFailed, Transport,
};
pub use proof::NotSent;
pub use session_object::{CoreLimits, SESSION_PATH, SessionObject, WebSocket};
