#![forbid(unsafe_code)]
#![no_main]
//! Any bytes as command lines, chunks of `BDAT` included.

use inkfold_smtp_codec_fuzz::reference::first_bare;
use inkfold_smtp_codec_fuzz::session::run;
use inkfold_smtp_codec_fuzz::{cut, error};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let (size, input) = cut(data);
    let log = run(64, &[input], &[]);
    assert_eq!(run(64, &[input], &[size]), log);

    // Without a chunk, each CRLF ends one command and a bare CR or LF ends the session.
    if !log.iter().any(|line| line.starts_with("BDAT")) && error(&log).is_none() {
        assert_eq!(first_bare(input, true), None);
        assert_eq!(
            input.windows(2).filter(|pair| *pair == b"\r\n").count(),
            log.len()
        );
    }
});
