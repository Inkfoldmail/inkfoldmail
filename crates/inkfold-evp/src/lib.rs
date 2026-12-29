#![forbid(unsafe_code)]
#![no_std]
//! The Edge to Vault Protocol (`no_std`, spec B4). So far the rules for when to send (card
//! T15a), the header and seven of the frames (card T15c), and the bounded reader of the vault's frames
//! (card T15d1); the pins are a later part of card T15. Also the frames between `edge-smtpd` and
//! `edge-keyd` (card T15e), which have the same header.

extern crate alloc;

mod frame;
mod incoming;
mod ipc;
mod sending;

pub use frame::{
    Ack, AuditHead, Budget, EdgeToVault, FrameError, KeyBundle, LARGEST_FRAME, Nack, SubmissionKey,
    Uuid, VaultToEdge,
};
pub use incoming::Incoming;
pub use ipc::{
    KeydToSession, Refusal, SealSignature, SessionToKeyd, SignSeal, SignTls, TlsSignature,
};
pub use sending::{Answer, Backoff, IN_FLIGHT, Key, Offer, Window};
