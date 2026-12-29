//! The look-alikes of card T08, sent through the whole session, and the other errors that end it.

use std::marker::PhantomData;

use super::fakes::{FakeTls, NoTls, Run, Script, Seen, body, flight, lines, paused, run, run_with};

const OPEN: [&str; 3] = [
    "EHLO a",
    "MAIL FROM:<a@example.org>",
    "RCPT TO:<b@example.com>",
];

/// A whole second message, for a server that takes the look-alike for the end of the first.
const HIDDEN: &str = "MAIL FROM:<forged@example.org>\r\nRCPT TO:<b@example.com>\r\n\
                      BDAT 6 LAST\r\nforged";

/// The sequence, and whether every CR and LF in it is part of a CRLF.
const CORPUS: [(&str, bool); 21] = [
    ("\n.\n", false),
    ("\n.\r\n", false),
    ("\r\n.\n", false),
    ("\r.\r", false),
    ("\r\n.\r", false),
    ("\n.\r", false),
    ("\r.\r\n", false),
    ("\r.\n", false),
    ("\n\n.\r\n", false),
    ("\r\n.\r\r\n", false),
    ("\r\r\n.\r\n", false),
    ("\r\n\r.\r\n", false),
    ("\r\n\n.\r\n", false),
    ("\r\n.\n\r", false),
    ("\n\r.\n\r", false),
    ("\r\0\n.\r\n", false),
    ("\r\n.\r\0\n", false),
    ("\r\n\0.\r\n", true),
    ("\r\n.\0\r\n", true),
    ("\r\n. \r\n", true),
    ("\r\n..\r\n", true),
];

const CUTS: [&[usize]; 4] = [&[usize::MAX], &[1], &[2], &[3, 5, 1]];

#[test]
fn no_look_alike_makes_a_second_message() {
    for (sequence, clean) in CORPUS {
        let content = format!("Hi{sequence}{HIDDEN}");
        let by_data = [flight(1, "DATA\r\n"), body(format!("{content}\r\n.\r\n"))];
        let chunk = flight(1, format!("BDAT {} LAST\r\n{content}", content.len()));
        for (message, answered) in [(&by_data[..], 5), (&[chunk][..], 4)] {
            for cuts in CUTS {
                let mut flights = lines(&OPEN);
                flights.extend(message.iter().cloned());
                flights.push(flight(1, "NOOP\r\n"));
                let world = run_with(Run::new(), flights, cuts);
                let seen = world.seen();
                assert_eq!(seen.len(), 2, "{sequence:?}");
                if clean {
                    assert_eq!(world.replies()[answered..], ["250 2.6.0", "250 2.0.0"]);
                    assert!(
                        matches!(&seen[1], Seen::Stored(text) if text.ends_with("forged")
                        || text.ends_with(r"forged\r\n"))
                    );
                } else {
                    assert_eq!(world.replies()[answered..], ["554 5.5.2"], "{sequence:?}");
                    assert!(matches!(&seen[1], Seen::Abandoned(_)), "{sequence:?}");
                }
            }
        }
    }
}

#[test]
fn bytes_behind_data_end_the_session() {
    let mut flights = lines(&OPEN);
    flights.push(flight(1, "DATA\r\nHi\r\n.\r\nNOOP\r\n"));
    let world = run(flights);
    assert_eq!(world.replies()[4..], ["554 5.5.1"]);
    assert_eq!(world.seen(), [Seen::Begin, Seen::Abandoned(String::new())]);
    // Also where `DATA` would be refused.
    let world = run(vec![flight(1, "DATA\r\nNOOP\r\n")]);
    assert_eq!(world.replies()[1..], ["554 5.5.1"]);
}

/// In a read of their own, but there when the session looks once more.
#[test]
fn bytes_that_follow_data_at_once_end_the_session() {
    for before in [&OPEN[..], &[]] {
        let mut flights = lines(before);
        // It is owed no reply for `DATA`, so it does not wait.
        flights.push(flight(0, "DATA\r\n"));
        flights.push(flight(1, "Hi\r\n.\r\n"));
        let world = run(flights);
        assert_eq!(world.replies()[before.len() + 1..], ["554 5.5.1"]);
        assert_eq!(world.stored(), 0);
    }
}

#[test]
fn errors_of_the_framer_get_one_reply_and_abandon_the_message() {
    for (bad, reply) in [
        ("NOOP\n", "554 5.5.2"),
        ("NOOP\rx", "554 5.5.2"),
        ("BDAT\r\n", "501 5.5.4"),
        ("BDAT 5 FIRST\r\n", "501 5.5.4"),
        (" BDAT 5\r\n", "501 5.5.4"),
        ("BDAT 99999999999999999999\r\n", "501 5.5.4"),
        ("BDAT 1\r\n\n", "554 5.5.2"),
        ("DATA\r\nx", "554 5.5.1"),
        ("STARTTLS\r\nx", "554 5.5.1"),
    ] {
        let mut flights = lines(&OPEN);
        flights.push(flight(1, "BDAT 2\r\nHi"));
        flights.push(flight(1, bad));
        flights.push(flight(1, "NOOP\r\n"));
        let world = run(flights);
        assert_eq!(world.replies()[5..], [reply], "{bad:?}");
        assert_eq!(
            world.seen(),
            [Seen::Begin, Seen::Abandoned("Hi".into())],
            "{bad:?}"
        );
    }
}

/// Rule 18: whatever is unread goes to the framer, however much it is, whether it came in the read of the
/// command or in the next, and whether the command is accepted or refused.
#[test]
fn every_unread_byte_goes_to_accept_and_refuse() {
    let greeted = &OPEN[..1];
    for (before, command, tls) in [
        (&OPEN[..], "DATA\r\n", true),
        (greeted, "DATA\r\n", true),
        (greeted, "STARTTLS\r\n", true),
        (greeted, "STARTTLS\r\n", false),
        (&[], "STARTTLS\r\n", true),
    ] {
        for count in [1, 6, 4_000] {
            let unread = &b"NOOP\r\n".repeat(700)[..count];
            for together in [true, false] {
                let mut flights = lines(before);
                if together {
                    flights.push(flight(1, [command.as_bytes(), unread].concat()));
                } else {
                    flights.push(flight(0, command));
                    flights.push(flight(1, unread));
                }
                let sent: usize = flights.iter().map(|flight| flight.bytes.len()).sum();
                let run = Run::new();
                let script = Script::new(&run.world, flights);
                let world = if tls {
                    let secure = Script::new(&run.world, lines(&["EHLO a"])).secure();
                    paused(run.serve(script, FakeTls(Some(secure))))
                } else {
                    paused(run.serve(script, NoTls(PhantomData)))
                };
                assert_eq!(
                    world.replies()[before.len() + 1..],
                    ["554 5.5.1"],
                    "{command}"
                );
                assert_eq!(world.lock().secure_output, b"");
                assert_eq!(world.lock().taken, sent, "all of it was looked at");
                assert_eq!(world.stored(), 0);
            }
        }
    }
}
