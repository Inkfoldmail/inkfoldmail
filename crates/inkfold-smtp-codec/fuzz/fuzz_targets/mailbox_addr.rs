#![forbid(unsafe_code)]
#![no_main]
//! Any bytes as the path of a `RCPT TO`, judged by the second reader of the integration tests.

use libfuzzer_sys::fuzz_target;

#[path = "../../tests/mailbox/reader.rs"]
mod reader;

fuzz_target!(|path: &[u8]| {
    assert_eq!(reader::run(path), reader::expected(path));
});
