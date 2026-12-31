#![forbid(unsafe_code)]
//! The strict reader and the writer, the envelope, the common forms, the errors, the objects of the methods and the
//! messages of the WebSocket, seen through the public interface only. Where a common form is tested, the objects are the tests' own.

mod admin;
mod arrays;
mod bare_numbers;
mod common_forms;
mod duplicates;
mod envelope;
mod errors;
mod examples;
mod features;
mod fields;
mod jmap_errors;
mod known_limit_stored;
mod limits;
mod login;
mod malformed;
mod members;
mod object_limits;
mod object_properties;
mod part_2_examples;
mod part_2_limits;
mod part_2_members;
mod part_2_properties;
mod problem;
mod properties;
mod rule_on_types;
mod session;
mod shape;
mod socket;
mod support;
