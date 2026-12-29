#![forbid(unsafe_code)]
#![no_std]
//! The Edge to Vault Protocol (`no_std`, spec B4). So far only the rules for when to send (card T15a);
//! the frames and the pins are later parts of card T15.

extern crate alloc;

mod sending;

pub use sending::{Answer, Backoff, IN_FLIGHT, Key, Offer, Window};
