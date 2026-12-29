#![forbid(unsafe_code)]
//! Strict JSON and the error names of the JMAP API (spec B4, B5.6). Ids, wire structs and the rest of the
//! error registry come with later task cards.
//!
//! [`read`] is the only way in for JSON from outside. It refuses what a lax parser lets through: a key given
//! twice, a number that does not fit, and anything over the [`Budget`].
//!
//! # The duty of every type that is read
//!
//! **Each struct, and each enum with fields, carries `#[serde(deny_unknown_fields)]`.** [`read`] cannot see
//! whether a type does, and a type without it drops unknown fields without a word. Each type comes with a
//! test that an unknown field is refused. `#[serde(flatten)]` does not work together with the attribute.

mod error_name;
mod json;

pub use error_name::ErrorName;
pub use json::{Budget, Error, read, write};
