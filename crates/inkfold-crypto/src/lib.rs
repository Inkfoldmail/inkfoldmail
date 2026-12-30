#![forbid(unsafe_code)]
//! KDF labels, AEAD, ARK wrap, HPKE, ORK wrap, known-answer tests (spec B4). So far: HPKE,
//! the wraps of the ARK and under it, and what an app computes to join (T37a). The label registry, the field encodings and Ed25519 are in `inkfold-signed`,
//! and this crate passes them on (SCR-089, decision 5).

pub mod hpke;
pub mod joining;
pub mod wrap;

pub use inkfold_signed::{ed25519, fields, labels};
