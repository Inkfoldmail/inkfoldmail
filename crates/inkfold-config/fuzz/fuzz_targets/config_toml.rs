#![forbid(unsafe_code)]
#![no_main]
//! Any bytes as the text of a configuration, behind its signature. No random input has a good one, so the target starts at
//! the step after it.

use inkfold_config::{Error, parse_unsigned};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &[u8]| {
    let result = parse_unsigned(text);
    assert!(matches!(result, Ok(()) | Err(Error::Shape | Error::Budget)));
});
