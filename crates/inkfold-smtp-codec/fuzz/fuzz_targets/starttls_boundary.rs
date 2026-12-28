#![forbid(unsafe_code)]
#![no_main]
//! `STARTTLS` after any bytes and before any others.

use inkfold_smtp_codec_fuzz::cut;
use inkfold_smtp_codec_fuzz::session::run;
use libfuzzer_sys::fuzz_target;

const BUDGET: usize = 64;

fuzz_target!(|data: &[u8]| {
    let (at, input) = cut(data);
    let (before, after) = input.split_at(at.min(input.len()));
    let before = [before, b"STARTTLS\r\n"].concat();
    let log = run(BUDGET, &[&before], &[]);
    // Only if the framer is at the start of a line there, and not in a chunk.
    if log.last().is_none_or(|line| line != "STARTTLS") {
        return;
    }

    // Bytes that did not wait for the reply are never read as commands.
    if !after.is_empty() {
        let early = [&before, after].concat();
        let expected = [&log[..], &["error: EarlyBytes".into()]].concat();
        assert_eq!(run(BUDGET, &[&early], &[]), expected);
        assert_eq!(run(BUDGET, &[&early], &[at]), expected);
    }

    // Nothing from before TLS changes what comes after it.
    let expected = [log, run(BUDGET, &[after], &[])].concat();
    assert_eq!(run(BUDGET, &[&before, after], &[]), expected);
});
