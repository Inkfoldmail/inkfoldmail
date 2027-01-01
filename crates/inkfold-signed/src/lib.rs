#![forbid(unsafe_code)]
//! What signed objects are made of (SCR-089, decision 5): the label registry, the field encodings and Ed25519;
//! and the objects themselves, so far the edge seal and the Directory. A vault program may link this crate, so it holds
//! no key wrap, no HPKE and no unseal code.

pub mod directory;
pub mod ed25519;
pub mod fields;
pub mod labels;
pub mod seal;
pub mod submission;
pub mod submission_key;
