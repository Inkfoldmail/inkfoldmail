#![forbid(unsafe_code)]
//! The push tasks of the vault (spec B4, B5.8; SCR-076, SCR-077). So far the queue (card T26a), which has no
//! clock, no network and no database, and logs nothing. The relay client is card T26b.

pub mod handle;
pub mod queue;
