#![forbid(unsafe_code)]
//! Strict JSON and the error names of the JMAP API (spec B4, B5.6), and the [`RoutingRecord`] of B5.2. Ids,
//! wire structs and the rest of the error registry come with later task cards.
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

mod error_name;
mod json;
mod objects;
mod routing;

pub use error_name::ErrorName;
pub use json::{Budget, Error, read, write};
pub use routing::{Mailbox, RoutingError, RoutingRecord, SizeBucket};
