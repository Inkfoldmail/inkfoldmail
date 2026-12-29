#![forbid(unsafe_code)]
//! Strict JSON and the error names of the JMAP API (spec B4, B5.6). Ids, wire structs and the rest of the
//! error registry come with later task cards.
//!
//! [`read`] is the only way in for JSON from outside. It refuses what a lax parser lets through: a key given
//! twice, a number that does not fit, and anything over the [`Budget`].
//!
//! # The duties of every type that is read
//!
//! **Each struct, and each enum with fields, carries `#[serde(deny_unknown_fields)]`.** [`read`] cannot see
//! whether a type does, and a type without it drops unknown fields without a word. Each type comes with a
//! test that an unknown field is refused. `#[serde(flatten)]` does not work together with the attribute.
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

pub use error_name::ErrorName;
pub use json::{Budget, Error, read, write};
