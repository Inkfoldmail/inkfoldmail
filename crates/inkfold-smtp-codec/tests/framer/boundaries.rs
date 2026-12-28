//! Chunk boundaries, and the two places where the client must wait for a reply.

use inkfold_smtp_codec::{Budget, Codec, Command, Error, Event};

use crate::session::{run, whole};

#[test]
fn a_crlf_may_be_cut_by_a_chunk_boundary() {
    let input = b"BDAT 2\r\na\rNOOP\r\nBDAT 2 LAST\r\n\nb";
    let expected = [
        "BDAT 2",
        "message a",
        "end of chunk",
        "NOOP",
        "BDAT 2 LAST",
        r"message \r\nb",
        "end of last chunk",
    ];
    for size in 1..=input.len() {
        assert_eq!(run(100, &[input], &[size]), expected, "pieces of {size}");
    }
}

#[test]
fn a_bare_ending_across_a_chunk_boundary_is_an_error() {
    for (input, error) in [
        ("BDAT 2\r\na\rBDAT 1\r\nb", "BareCr"),
        ("BDAT 2\r\na\rBDAT 1\r\n\r", "BareCr"),
        ("BDAT 2\r\na\rBDAT 0 LAST\r\n", "BareCr"),
        ("BDAT 2 LAST\r\na\r", "BareCr"),
        ("BDAT 1\r\naBDAT 1\r\n\n", "BareLf"),
        // The CR of the message and the LF after the command line do not make a CRLF.
        ("BDAT 2\r\na\r\n", "BareLf"),
    ] {
        for size in 1..=input.len() {
            let log = run(100, &[input.as_bytes()], &[size]);
            let last = log.last().map(String::as_str);
            assert_eq!(last, Some(&*format!("error: {error}")), "{input:?}");
        }
    }
}

#[test]
fn a_dropped_message_takes_its_cut_crlf_with_it() {
    let log = whole(&[b"BDAT 2\r\na\rRSET\r\nBDAT 1 LAST\r\nb"]);
    assert_eq!(log.last().map(String::as_str), Some("end of last chunk"));
}

#[test]
fn bytes_after_data_and_starttls_must_wait_for_the_reply() {
    for verb in ["DATA", "STARTTLS"] {
        for early in ["x", "\r\n", ".\r\n", "NOOP\r\n"] {
            let input = format!("{verb}\r\n{early}");
            for size in 1..=input.len() {
                let log = run(100, &[input.as_bytes()], &[size]);
                assert_eq!(
                    log,
                    [verb, "error: EarlyBytes"],
                    "{input:?} in pieces of {size}"
                );
            }
        }
    }
}

/// Takes one event from `input`, which must hold exactly one, and says whether it is `DATA` or `STARTTLS`.
fn waits(codec: &mut Codec, mut input: &[u8]) -> bool {
    let event = codec.next(&mut input);
    assert_eq!(input, []);
    matches!(
        event,
        Ok(Some(Event::Command(Command::Data | Command::StartTls)))
    )
}

fn error(codec: &mut Codec, mut input: &[u8]) -> Option<Error> {
    codec.next(&mut input).err()
}

#[test]
fn a_session_that_feeds_before_it_answers_gets_an_error() {
    for line in ["DATA\r\n", "STARTTLS\r\n"] {
        let mut codec = Codec::new(Budget::new(100));
        assert!(waits(&mut codec, line.as_bytes()));
        assert_eq!(error(&mut codec, b""), None);
        assert_eq!(error(&mut codec, b"N"), Some(Error::EarlyBytes));
        assert_eq!(codec.accept(b""), Err(Error::EarlyBytes));
    }
}

#[test]
fn a_refused_data_or_starttls_goes_back_to_commands() {
    for line in ["DATA\r\n", "STARTTLS\r\n"] {
        let mut codec = Codec::new(Budget::new(100));
        assert!(waits(&mut codec, line.as_bytes()));
        assert_eq!(codec.refuse(b""), Ok(()));
        assert!(waits(&mut codec, line.as_bytes()), "commands go on");
        assert_eq!(codec.refuse(b"x"), Err(Error::EarlyBytes));
        assert_eq!(error(&mut codec, b"NOOP\r\n"), Some(Error::EarlyBytes));
    }
}

/// A refused STARTTLS changes nothing, so it must not renew the budget of an open message either.
#[test]
fn a_refused_starttls_keeps_the_message() {
    let mut codec = Codec::new(Budget::new(1));
    let mut input = &b"BDAT 1\r\na"[..];
    while let Ok(Some(_)) = codec.next(&mut input) {}
    assert!(waits(&mut codec, b"STARTTLS\r\n"));
    assert_eq!(codec.refuse(b""), Ok(()));
    let mut input = &b"BDAT 1\r\n"[..];
    assert!(matches!(
        codec.next(&mut input),
        Ok(Some(Event::Command(Command::Bdat { .. })))
    ));
    assert!(matches!(
        codec.next(&mut input),
        Ok(Some(Event::OverBudget))
    ));
}

#[test]
fn answering_a_command_that_is_not_open_is_an_error_and_final() {
    for answer in [Codec::accept, Codec::refuse] {
        let mut codec = Codec::new(Budget::new(100));
        assert_eq!(answer(&mut codec, b""), Err(Error::NothingToAnswer));
        assert_eq!(error(&mut codec, b"NOOP\r\n"), Some(Error::NothingToAnswer));
    }
}

#[test]
fn an_error_is_final() {
    let mut codec = Codec::new(Budget::new(100));
    assert_eq!(error(&mut codec, b"NOOP\n"), Some(Error::BareLf));
    codec.reset_message();
    assert_eq!(error(&mut codec, b"NOOP\r\n"), Some(Error::BareLf));
    assert_eq!(error(&mut codec, b""), Some(Error::BareLf));
    assert_eq!(codec.accept(b""), Err(Error::BareLf));
    assert_eq!(codec.refuse(b""), Err(Error::BareLf));
}

#[test]
fn the_session_can_drop_a_chunked_message() {
    let mut codec = Codec::new(Budget::new(2));
    let mut input = &b"BDAT 2\r\na\r"[..];
    while let Ok(Some(_)) = codec.next(&mut input) {}
    codec.reset_message();
    let mut input = &b"BDAT 2 LAST\r\nbc"[..];
    let mut events = 0;
    while let Ok(Some(_)) = codec.next(&mut input) {
        events += 1;
    }
    assert_eq!(events, 3);
}

/// The session must refuse DATA in the middle of a chunked message. If it does not, the CR that the last
/// chunk left behind still cannot vanish.
#[test]
fn data_after_a_cut_crlf_is_an_error() {
    let log = whole(&[b"BDAT 2\r\na\rDATA\r\n", b".\r\n"]);
    assert_eq!(log.last().map(String::as_str), Some("error: BareCr"));
}

/// Dropping a message is for between commands. In the middle of one it must not lose the held CR.
#[test]
fn a_message_that_is_still_arriving_cannot_be_dropped() {
    for (open, first) in [("DATA\r\n", "a\r"), ("BDAT 9\r\n", "a\r")] {
        let mut codec = Codec::new(Budget::new(100));
        if waits(&mut codec, open.as_bytes()) {
            assert_eq!(codec.accept(b""), Ok(()));
        }
        let mut input = first.as_bytes();
        while let Ok(Some(_)) = codec.next(&mut input) {}
        codec.reset_message();
        assert_eq!(error(&mut codec, b"b"), Some(Error::BareCr), "{open:?}");
    }
}

#[test]
fn an_error_says_what_was_wrong() {
    assert_eq!(Error::BareLf.to_string(), "bare LF");
    assert_eq!(Error::EarlyBytes.to_string(), "bytes sent before the reply");
}
