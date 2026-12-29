#![forbid(unsafe_code)]
//! The strict reader and the writer, the envelope, the common forms and the errors, seen through the public
//! interface only. The objects are the tests' own.

mod arrays;
mod bare_numbers;
mod common_forms;
mod duplicates;
mod envelope;
mod errors;
mod features;
mod fields;
mod jmap_errors;
mod known_limit_stored;
mod limits;
mod malformed;
mod problem;
mod properties;
mod rule_on_types;
mod session;
mod shape;
mod support;
