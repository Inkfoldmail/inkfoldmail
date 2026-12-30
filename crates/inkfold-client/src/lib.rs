#![forbid(unsafe_code)]
//! What every client does (SCR-067): so far the signed request. The library has no runtime, thread, socket, file or
//! screen: the app brings those through the traits [`Transport`], [`DeviceKey`], [`Store`], [`Clock`] and
//! [`AccountKeys`].
//!
//! **Dropping a future gives the request up.** A late answer then has no way in.
//!
//! Not reviewed by a cryptographer (spec B6.9).

mod date;
mod exchange;
mod memory;
mod platform;
mod proof;
#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod testing;

pub use exchange::{Answer, Call, Exchange, Name, Outcome, Refusal};
pub use memory::{MemoryHold, MemoryKey, MemoryStore};
pub use platform::{
    AccountKeys, Clock, DeviceKey, Hold, MAX_ANSWER, Method, NoAnswer, NoSignature, NotAvailable,
    Request, Response, Store, StoreFailed, Transport,
};
pub use proof::NotSent;
