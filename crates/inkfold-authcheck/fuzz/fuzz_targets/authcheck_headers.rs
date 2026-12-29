#![forbid(unsafe_code)]
#![no_main]
//! Any bytes as a message, as a header block and as an `Authentication-Results` value.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| inkfold_authcheck_fuzz::headers(data));
