#![forbid(unsafe_code)]
//! The framer, seen through its public interface only.

mod boundaries;
mod chunks;
mod commands;
mod limits;
mod reference;
mod session;
mod smuggling;
mod three_chunks;
