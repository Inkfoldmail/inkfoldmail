#![forbid(unsafe_code)]
//! Strict JSON, the error names and the text forms of the JMAP API (spec B4, B5.6), and the [`RoutingRecord`]
//! of B5.2. Wire structs and the rest of the error registry come with later task cards.
//!
//! [`read`] is the only way in for JSON from outside. It refuses what a lax parser lets through: a key given
//! twice, a number that does not fit, and anything over the [`Budget`].
//!
//! # The duties of every type that is read
//!
//! **Each struct, and each enum with fields, carries `#[serde(deny_unknown_fields)]`.** [`read`] cannot see
//! whether a type does, and a type without it drops unknown fields without a word. Each type comes with a
//! test that an unknown field is refused.
//!
//! **No array for an object** (SCR-048). [`read`] refuses an array where a struct or a struct variant is asked
//! for: it has no field names, so nothing would notice an unknown field or two fields that changed places.
//! `serde` stores some values first and reads them again from its own copy, where [`read`] cannot refuse
//! anything. So:
//!
//! - A type that is read uses no `tag`, `content`, `untagged` or `flatten` in a `#[serde(…)]` attribute, on the
//!   type, on a variant or on a field. One variant marked `untagged` opens its whole enum: its ordinary
//!   variants then take an array for an object too. `flatten` does not work together with
//!   `deny_unknown_fields` either.
//! - A stored value, such as a `serde_json::Value`, is read into a type only through this crate.
//! - A wire type holds first-party types and those of `std` only. A type from another dependency may store a
//!   value inside its own reader, and no search of our sources sees that: such a type gets a refusal test of
//!   its own.
//! - A reader written by hand takes no array for an object.
//!
//! A wire type that is an array is a tuple, a tuple struct, or a struct with `#[serde(from = "…")]` and a tuple.
//!
//! **The key type of a map has exactly one text for each value:** `String`, or a type that reads one spelling
//! only. [`read`] compares the texts of the keys. When two texts give one value, the later member replaces
//! the earlier one without an error. So there is no `#[serde(alias)]` on an enum that is a key, and no
//! 128-bit integer key, for which `0` and `-0` are the same.
//!
//! **No 128-bit integers and no floats.** `-0` is read into an `i128` and refused for every smaller integer.
//! A float is rounded, may become infinite, and is then written as `null`.
//!
//! # Which type stands for which value (SCR-053)
//!
//! | Value | Type | In JSON |
//! |---|---|---|
//! | account id | [`AccountId`] | `"00010203-0405-0607-0809-0a0b0c0d0e0f"` |
//! | blob id | [`BlobId`] | `"b9f00102030405060708090a0b0c0d0e"` |
//! | device id | [`DeviceId`] | as a blob id |
//! | email id | [`EmailId`] | `"e7Q"`, which is 250 |
//! | mailbox id | [`MailboxId`] | `"m1"`, which is 1 |
//! | state | [`State`] | `"s4K2"`, which is 4738 |
//! | bytes | [`Bytes`] | `"VkUB"`, which is `56 45 01` |
//! | bytes of a fixed length, such as `edgeSig` | [`FixedBytes`] | as bytes |
//! | integer | [`Int`] | a number from −(2^53 − 1) to 2^53 − 1 |
//! | integer that is never negative | [`UnsignedInt`] | a number from 0 to 2^53 − 1 |
//!
//! **One value has one text.** Each type reads exactly the text that it writes, once the escapes of JSON are
//! decoded. The ids and the state can be keys of a map.
//!
//! **A wire struct of the API uses [`Int`] or [`UnsignedInt`], never a bare `u64`, `i64`, `usize` or `isize`.**
//! [`read`] does not see a forgotten one. A narrower type, such as `u32`, keeps its own range. JSON outside the
//! API, such as the claims of a proof, is not bound by this.

mod bytes;
mod error_name;
mod ids;
mod integers;
mod json;
mod objects;
mod routing;
mod text;

pub use bytes::{Bytes, FixedBytes};
pub use error_name::ErrorName;
pub use ids::{AccountId, BlobId, DeviceId, EmailId, MailboxId, State};
pub use integers::{Int, UnsignedInt};
pub use json::{Budget, Error, read, write};
pub use routing::{Mailbox, RoutingError, RoutingRecord, SizeBucket};
