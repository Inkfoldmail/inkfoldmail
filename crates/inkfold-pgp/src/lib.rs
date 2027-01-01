#![forbid(unsafe_code)]
//! The only door to `OpenPGP` (spec B4, B5.2, B6.4).
//!
//! [`seal_message`] encrypts to a certificate in two steps: first the session-key packets (`pkesk`),
//! then the encrypted body (`seipd`), fed piece by piece and padded to exactly the length that the
//! caller names (SCR-138). **That length must be a bucket size from `inkfold-envelope`:** this crate does
//! not know the sizes, and [`smallest_body`] gives it the number that it takes. The two parts joined,
//! `pkesk` first, are a standard `OpenPGP` message; [`split_pkesk`] takes such a message apart.
//! [`open_message`] decrypts. **Sealing is not reviewed by a cryptographer.**
//!
//! One format is written and read: version 6 session-key packets for ML-KEM-768+X25519 or X25519, and
//! a version 2 body with AES-256 and OCB. Anything else is an [`Error`]. Signatures inside a message
//! are skipped, **not verified**. Packet headers of the legacy form are accepted as well as the current
//! one, in messages and in keys.
//!
//! # Staging
//!
//! [`StagingWriter`] and [`StagingReader`] use the chunks of the same body with no packet around them
//! and no recipient, for a message that one process holds back while it arrives (SCR-107). **Not
//! reviewed by a cryptographer.**
//!
//! # Randomness
//!
//! Sealing draws from the operating system. [`seal_message`] draws the session key and the salt and
//! returns [`Error::RandomSource`] if that fails, and so does [`BodyTail::next`] for the pad. If the
//! system fails between the first draw and the library's own draws, which are all inside
//! [`seal_message`], `rand_core` panics and nothing is sealed (SCR-017).
//!
//! The interface is provisional until `spec/crypto.md` is written.

mod body;
mod budget;
mod error;
mod key;
mod message;
mod packets;
mod staging;

pub use body::{BodyTail, BodyWriter, PreparedBody, seal_message, smallest_body};
pub use budget::Budget;
pub use error::Error;
pub use key::{Certificate, SecretKey, Subkey};
pub use message::{open_message, split_pkesk};
pub use staging::{StagedMessage, StagingReader, StagingWriter};
