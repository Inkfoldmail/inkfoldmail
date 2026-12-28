#![forbid(unsafe_code)]
#![no_main]
//! Any bytes as the content of `DATA`, against the reference.

use inkfold_smtp_codec_fuzz::cut;
use inkfold_smtp_codec_fuzz::reference::expected_data;
use inkfold_smtp_codec_fuzz::session::run;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let (size, input) = cut(data);
    let flights = [&b"DATA\r\n"[..], input];
    let log = run(usize::MAX, &flights, &[size]);
    let expected = expected_data(input);
    // After the end of the data, commands go on.
    assert_eq!(log.get(..expected.len()), Some(&expected[..]));
    if expected.last().is_none_or(|line| line != "end of data") {
        assert_eq!(log.len(), expected.len());
    }

    // The same with a budget that runs out.
    assert_eq!(run(size, &flights, &[size]), run(size, &flights, &[]));
});
