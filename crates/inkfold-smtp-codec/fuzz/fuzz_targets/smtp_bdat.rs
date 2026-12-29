#![forbid(unsafe_code)]
#![no_main]
//! Any bytes as one message in `BDAT` chunks of any sizes.

use inkfold_smtp_codec_fuzz::reference::first_bare;
use inkfold_smtp_codec_fuzz::session::run;
use inkfold_smtp_codec_fuzz::{cut, error};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let (size, mut rest) = cut(data);
    let (mut input, mut message) = (Vec::new(), Vec::new());
    // Each chunk is a byte for its length and then its bytes.
    while let [length, after @ ..] = rest {
        let (chunk, after) = after.split_at(after.len().min(usize::from(*length)));
        let last = if after.is_empty() { " LAST" } else { "" };
        input.extend_from_slice(format!("BDAT {}{last}\r\n", chunk.len()).as_bytes());
        input.extend_from_slice(chunk);
        message.extend_from_slice(chunk);
        rest = after;
    }

    let log = run(usize::MAX, &[&input], &[size]);
    let text: String = log
        .iter()
        .filter_map(|line| line.strip_prefix("message "))
        .collect();
    match first_bare(&message, false) {
        Some(at) => {
            assert!(matches!(error(&log), Some("BareLf" | "BareCr")), "{log:?}");
            assert_eq!(text, message[..at].escape_ascii().to_string());
        }
        None => {
            assert_eq!(error(&log), None);
            assert_eq!(text, message.escape_ascii().to_string());
        }
    }

    // The same with a budget that runs out.
    assert_eq!(run(size, &[&input], &[size]), run(size, &[&input], &[]));
});
