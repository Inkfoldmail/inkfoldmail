//! Chunk boundaries, and the two places where the client must wait for a reply.

use inkfold_smtp_codec::{Budget, Codec, Command, Error, Event};

use crate::session::{run, whole};

#[test]
fn a_crlf_may_be_cut_by_a_chunk_boundary() {
    let input = b"BDAT 2\r\na\rBDAT 2 LAST\r\n\nb";
    let expected = [
        "BDAT 2",
        "message a",
        "end of chunk",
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

/// The LF that would complete the CR can only come in another chunk, so any other command proves it bare.
#[test]
fn only_a_chunk_may_follow_a_chunk_that_ends_in_cr() {
    for (command, error) in [
        ("RSET", "BareCr"),
        ("NOOP", "BareCr"),
        ("EHLO x", "BareCr"),
        ("HELO x", "BareCr"),
        ("MAIL FROM:<a@example.org>", "BareCr"),
        ("RCPT TO:<a@example.org>", "BareCr"),
        ("DATA", "BareCr"),
        ("STARTTLS", "BareCr"),
        ("QUIT", "BareCr"),
        ("VRFY a", "BareCr"),
        ("EXPN a", "BareCr"),
        ("MAIL a", "BareCr"),
        ("", "BareCr"),
        // It may be a BDAT, but where its chunk ends is unknown.
        ("BDAT x", "BadChunkSize"),
        ("BDATA 1", "BadChunkSize"),
        (" BDAT 1", "BadChunkSize"),
    ] {
        let input = format!("BDAT 2\r\na\r{command}\r\nBDAT 1 LAST\r\n\n");
        let error = format!("error: {error}");
        let expected = ["BDAT 2", "message a", "end of chunk", &error];
        for size in 1..=input.len() {
            let log = run(100, &[input.as_bytes()], &[size]);
            assert_eq!(log, expected, "{command:?} in pieces of {size}");
        }
    }
}

/// The LF that opens the second message must not be completed by the CR of the first, also when the
/// session forgets `reset_message` after the `EHLO`.
#[test]
fn a_cr_from_a_dropped_message_completes_nothing() {
    let input = b"BDAT 1\r\n\rEHLO x\r\nMAIL FROM:<a@b>\r\nBDAT 1 LAST\r\n\nNOOP\r\n";
    for budget in [1, 100] {
        for size in 1..=input.len() {
            let log = run(budget, &[input], &[size]);
            assert_eq!(log, ["BDAT 1", "end of chunk", "error: BareCr"]);
        }
    }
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

/// The session says that nothing is unread, but the framer saw the rest of the read.
#[test]
fn bytes_in_the_same_read_are_early_whatever_the_session_says() {
    for answer in [Codec::accept, Codec::refuse] {
        for flight in ["STARTTLS\r\nEHLO x\r\n", "DATA\r\nNOOP\r\n"] {
            let mut codec = Codec::new(Budget::new(100));
            let mut input = flight.as_bytes();
            assert!(matches!(
                codec.next(&mut input),
                Ok(Some(Event::Command(Command::Data | Command::StartTls)))
            ));
            assert_eq!(answer(&mut codec, b""), Err(Error::EarlyBytes));
            assert_eq!(error(&mut codec, input), Some(Error::EarlyBytes));
        }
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
    drain(&mut codec, b"BDAT 1\r\na");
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
    for (input, expected) in [
        ("NOOP\n", Error::BareLf),
        ("NOOP\r\r\n", Error::BareCr),
        ("BDAT 1\r\n\rNOOP\r\n", Error::BareCr),
        ("BDAT x\r\nNOOP\r\n", Error::BadChunkSize),
        ("BDAT 1\r\n\rBDAT x\r\nNOOP\r\n", Error::BadChunkSize),
    ] {
        let mut codec = Codec::new(Budget::new(100));
        drain(&mut codec, input.as_bytes());
        for next in ["", "NOOP\r\n", "BDAT 1 LAST\r\n\n"] {
            assert_eq!(error(&mut codec, next.as_bytes()), Some(expected));
            assert_eq!(codec.accept(b""), Err(expected));
            assert_eq!(codec.refuse(b""), Err(expected));
            codec.reset_message();
        }
        assert_eq!(error(&mut codec, b""), Some(expected), "{input:?}");
    }
}

/// Takes every event that is due, and says whether the budget covered them.
fn drain(codec: &mut Codec, mut input: &[u8]) -> bool {
    let mut covered = true;
    let mut events_left = 2 * input.len() + 2;
    while let Ok(Some(event)) = codec.next(&mut input) {
        covered &= !matches!(event, Event::OverBudget);
        assert!(events_left > 0, "events without end");
        events_left -= 1;
    }
    covered
}

#[test]
fn the_session_can_drop_a_chunked_message() {
    let mut codec = Codec::new(Budget::new(2));
    assert!(drain(&mut codec, b"BDAT 2\r\nab"));
    codec.reset_message();
    assert!(drain(&mut codec, b"BDAT 2 LAST\r\nbc"));
    assert_eq!(error(&mut codec, b""), None);
}

/// Dropping the message does not drop the CR: what the client sends next still decides whether it is bare.
#[test]
fn a_dropped_message_does_not_lose_its_cr() {
    for (next, expected) in [
        ("BDAT 1 LAST\r\n\n", None),
        ("BDAT 1 LAST\r\nb", Some(Error::BareCr)),
        ("NOOP\r\n", Some(Error::BareCr)),
    ] {
        let mut codec = Codec::new(Budget::new(2));
        drain(&mut codec, b"BDAT 2\r\na\r");
        codec.reset_message();
        drain(&mut codec, next.as_bytes());
        assert_eq!(error(&mut codec, b""), expected, "{next:?}");
    }
}

/// Nor does it renew the budget of a message that is still arriving.
#[test]
fn a_message_that_is_still_arriving_keeps_its_budget() {
    let mut codec = Codec::new(Budget::new(2));
    assert!(waits(&mut codec, b"DATA\r\n"));
    assert_eq!(codec.accept(b""), Ok(()));
    drain(&mut codec, b"ab");
    codec.reset_message();
    let mut input = &b"c"[..];
    assert!(matches!(
        codec.next(&mut input),
        Ok(Some(Event::OverBudget))
    ));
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
        drain(&mut codec, first.as_bytes());
        codec.reset_message();
        assert_eq!(error(&mut codec, b"b"), Some(Error::BareCr), "{open:?}");
    }
}

#[test]
fn an_error_says_what_was_wrong() {
    assert_eq!(Error::BareLf.to_string(), "bare LF");
    assert_eq!(Error::EarlyBytes.to_string(), "bytes sent before the reply");
}
