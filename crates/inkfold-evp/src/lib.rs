#![forbid(unsafe_code)]
#![no_std]
//! The Edge to Vault Protocol (`no_std`, spec B4). So far the rules for when to send (card
//! T15a), and the header and seven of the frames (card T15c); the pins are a later part of card T15.

extern crate alloc;

mod frame;
mod sending;

pub use frame::{
    Ack, AuditHead, Budget, EdgeToVault, FrameError, KeyBundle, Nack, SubmissionKey, Uuid,
    VaultToEdge,
};
pub use sending::{Answer, Backoff, IN_FLIGHT, Key, Offer, Window};
