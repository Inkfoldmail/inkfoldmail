#![forbid(unsafe_code)]
#![no_main]
//! Any bytes as a signature field, with any key record.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| inkfold_authcheck_fuzz::signature(data));
