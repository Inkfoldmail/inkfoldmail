#![forbid(unsafe_code)]
#![no_main]
//! Any bytes as a reply, judged by the reference of the integration tests. The first three bytes say how
//! the rest is cut, how many lines it may have, and how many bytes, in eights.

use inkfold_smtp_codec_fuzz::cut;
use libfuzzer_sys::fuzz_target;

#[path = "../../tests/reply/run.rs"]
mod run;

fuzz_target!(|data: &[u8]| {
    let (size, rest) = cut(data);
    let (lines, rest) = cut(rest);
    let (eights, input) = cut(rest);
    let log = run::expected(eights * 8, lines, input);
    assert_eq!(run::run(eights * 8, lines, input, &[]), log);
    assert_eq!(run::run(eights * 8, lines, input, &[size]), log);
});
