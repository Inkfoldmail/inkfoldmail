//! The session seen from the network and from behind its traits.
#![expect(clippy::unused_async_trait_impl, reason = "the fakes answer at once")]

mod deadlines;
pub mod fakes;
mod limits;
pub mod log;
mod mail;
mod messages;
mod place;
mod properties;
mod replies;
mod runtime;
mod smuggling;
