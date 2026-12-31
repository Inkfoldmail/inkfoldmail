//! What reaches the store, and that `250` comes only after it said "stored".

use std::time::Duration;

use super::fakes::{Flight, Run, Seen, body, flight, lines, run, run_with};
use crate::envelope::MESSAGE_BYTES;
use crate::ports::Outcome;

const OPEN: [&str; 3] = [
    "EHLO a",
    "MAIL FROM:<a@example.org>",
    "RCPT TO:<b@example.com>",
];

fn opened(then: impl IntoIterator<Item = Flight>) -> Vec<Flight> {
    let mut flights = lines(&OPEN);
    flights.extend(then);
    flights
}

fn data(content: &str) -> [Flight; 2] {
    [flight(1, "DATA\r\n"), body(content)]
}

#[test]
fn a_message_by_data() {
    let world = run(opened(data("Hi\r\n..dot\r\n.\r\n")));
    assert_eq!(world.replies()[4..], ["354 Start mail input", "250 2.6.0"]);
    assert_eq!(
        world.seen(),
        [Seen::Begin, Seen::Stored(r"Hi\r\n.dot\r\n".into())]
    );
}

#[test]
fn a_message_in_chunks() {
    let world = run(opened([
        flight(1, "BDAT 5\r\nHi\r\n."),
        // White space at the end, and leading zeros: chunks to this framer.
        flight(1, "BDAT 03 \r\n\r\nA"),
        flight(1, "BDAT 0000000000000000000000000000001 LAST \t\r\nB"),
        flight(1, "BDAT 0\r\n"),
    ]));
    assert_eq!(
        world.replies()[4..],
        ["250 2.0.0", "250 2.0.0", "250 2.6.0", "503 5.5.1"]
    );
    assert_eq!(
        world.seen(),
        [Seen::Begin, Seen::Stored(r"Hi\r\n.\r\nAB".into())]
    );
}

/// B5.1 as it stands, and option 1 of SCR-020, which is open.
#[test]
fn a_nul_in_the_content_is_passed_on() {
    let world = run(opened(data("a\0b\r\n.\r\n")));
    assert_eq!(
        world.seen(),
        [Seen::Begin, Seen::Stored(r"a\x00b\r\n".into())]
    );
    let world = run(opened([flight(1, "BDAT 3 LAST\r\na\0b")]));
    assert_eq!(world.seen(), [Seen::Begin, Seen::Stored(r"a\x00b".into())]);
}

#[test]
fn each_answer_of_the_store_gives_its_reply() {
    for (outcome, reply) in [
        (Outcome::Stored, "250 2.6.0"),
        (Outcome::NoKey, "451 4.7.0"),
        (Outcome::NoRoom, "452 4.3.1"),
    ] {
        let start = |then: &[Flight]| {
            let run = Run {
                outcome,
                // `FakeMessage::end` checks that no 250 is written while it works.
                delay: Duration::from_hours(1),
                ..Run::new()
            };
            let mut flights = opened(then.iter().cloned());
            flights.extend(lines(&["MAIL FROM:<>", "RSET", "MAIL FROM:<>"]));
            run_with(run, flights, &[usize::MAX])
        };
        let by_data = start(&data("Hi\r\n.\r\n"));
        assert_eq!(by_data.replies()[5], reply);
        assert_eq!(
            by_data.replies()[6],
            "250 2.1.0",
            "after DATA the next one may begin"
        );
        let in_chunks = start(&[flight(1, "BDAT 2 LAST\r\nHi")]);
        assert_eq!(in_chunks.replies()[4], reply);
        // And after a last chunk, refused or not (rule 6).
        assert_eq!(
            in_chunks.replies()[5..],
            ["250 2.1.0", "250 2.0.0", "250 2.1.0"]
        );
        assert_eq!(in_chunks.seen().len(), 2);
    }
}

#[test]
fn data_after_a_chunk_is_refused_and_abandons_the_message() {
    let world = run(opened([
        flight(1, "BDAT 5\r\nHi\r\n."),
        flight(1, "DATA\r\n"),
        flight(1, "BDAT 6 LAST\r\nQUIT\r\n"),
        flight(3, "RSET\r\nNOOP\r\nMAIL FROM:<>\r\n"),
    ]));
    assert_eq!(
        world.replies()[5..],
        [
            "503 5.5.1",
            "503 5.5.1",
            "250 2.0.0",
            "250 2.0.0",
            "250 2.1.0"
        ]
    );
    assert_eq!(
        world.seen(),
        [Seen::Begin, Seen::Abandoned(r"Hi\r\n.".into())]
    );
}

/// As above, with the commands in the read of the chunk.
#[test]
fn data_after_a_chunk_in_the_same_read() {
    for cuts in [&[usize::MAX][..], &[1], &[13, 3]] {
        let world = run_with(
            Run::new(),
            opened([
                flight(2, "BDAT 5\r\nHi\r\n.DATA\r\n"),
                flight(2, "BDAT 6 LAST\r\nQUIT\r\nMAIL FROM:<>\r\n"),
            ]),
            cuts,
        );
        assert_eq!(
            world.replies()[4..],
            ["250 2.0.0", "503 5.5.1", "503 5.5.1", "250 2.1.0"]
        );
        let abandoned = [Seen::Begin, Seen::Abandoned(r"Hi\r\n.".into())];
        assert_eq!(world.seen(), abandoned);

        // With bytes behind the `DATA`, the client did not wait.
        let early = "BDAT 5\r\nHi\r\n.DATA\r\nNOOP\r\nQUIT\r\n";
        let world = run_with(Run::new(), opened([flight(2, early)]), cuts);
        assert_eq!(world.replies()[4..], ["250 2.0.0", "554 5.5.1"]);
        assert_eq!(world.seen(), abandoned);
    }
}

#[test]
fn a_refused_chunk_is_never_read_as_commands() {
    for (before, chunk) in [
        (&["EHLO a"][..], "BDAT 6\r\nQUIT\r\n"),
        (&["EHLO a"], "BDAT 5\r\nQUIT "),
        (&["EHLO a", "MAIL FROM:<>"], "BDAT 6 LAST\r\nQUIT\r\n"),
        (
            &["HELO a", "MAIL FROM:<>", "RCPT TO:<b@x>"],
            "BDAT 6 LAST\r\nQUIT\r\n",
        ),
    ] {
        let mut flights = lines(before);
        // In the same read as the commands behind it.
        flights.push(flight(3, format!("{chunk}NOOP\r\nVRFY\r\n")));
        let world = run(flights);
        let at = before.len() + 1;
        assert_eq!(
            world.replies()[at..],
            ["503 5.5.1", "250 2.0.0", "252 2.5.0"]
        );
        assert_eq!(world.seen(), []);
    }
}

/// `BDAT 5` whose five bytes are `QUIT` and the CR of its line: the LF behind it is a command line's.
#[test]
fn a_refused_chunk_that_cuts_a_crlf_ends_the_session() {
    let world = run(lines(&["EHLO a", "BDAT 5\r\nQUIT"]));
    assert_eq!(world.replies()[2..], ["503 5.5.1", "554 5.5.2"]);
}

#[test]
fn a_message_that_is_not_finished_is_abandoned() {
    for end in ["RSET", "EHLO b", "HELO b", "QUIT", "BDAT x"] {
        let world = run(opened([
            flight(1, "BDAT 2\r\nHi"),
            flight(1, format!("{end}\r\n")),
        ]));
        assert_eq!(
            world.seen(),
            [Seen::Begin, Seen::Abandoned("Hi".into())],
            "{end}"
        );
    }
}

/// Cut at every byte: stored only if the end had arrived, and `250` only if it was stored.
#[test]
fn a_connection_that_ends_early_stores_nothing() {
    let all = b"BDAT 4\r\nHi\r\nBDAT 3 LAST\r\nyou";
    for length in 0..=all.len() {
        let world = run(opened([flight(2, &all[..length])]));
        let whole = length == all.len();
        assert_eq!(
            world.stored(),
            usize::from(whole),
            "{length} bytes of chunks"
        );
        let accepted = world.replies().iter().any(|reply| reply == "250 2.6.0");
        assert_eq!(accepted, whole);
        let begun = length >= b"BDAT 4\r\n".len();
        assert_eq!(world.seen().len(), 2 * usize::from(begun), "{length}");
    }
    let content = "Hi\r\n.\r\n";
    for length in 0..=content.len() {
        let world = run(opened(data(&content[..length])));
        assert_eq!(world.stored(), usize::from(length == content.len()));
        assert_eq!(world.seen().len(), 2);
    }
}

/// Rule 6: whatever the refusal, the transaction is over and the next `MAIL` is accepted, and no byte of the
/// chunk is read as a command.
#[test]
fn a_refused_last_chunk_ends_the_transaction() {
    const COMMANDS: &str = "\r\nRSET\r\nMAIL FROM:<forged@x>\r\nRCPT TO:<b@x>\r\nDATA\r\nQUIT\r\n";
    let last = |size: usize| {
        let mut bytes = format!("BDAT {size} LAST\r\n{COMMANDS}").into_bytes();
        let fill = size - 2 * COMMANDS.len();
        bytes.resize(bytes.len() + fill, b'a');
        bytes.extend(COMMANDS.as_bytes());
        bytes
    };
    let small = last(2 * COMMANDS.len());
    let first = flight(1, "BDAT 4\r\nHi\r\n");
    let refused_first = flight(1, "BDAT 6\r\nQUIT\r\n");
    for (outcome, before, chunk, reply) in [
        (
            Outcome::NoKey,
            vec![first.clone()],
            small.clone(),
            "451 4.7.0",
        ),
        (
            Outcome::NoRoom,
            vec![first.clone()],
            small.clone(),
            "452 4.3.1",
        ),
        // Too large together with the first one, and just small enough to be dropped.
        (
            Outcome::Stored,
            vec![first.clone()],
            last(MESSAGE_BYTES),
            "552 5.3.4",
        ),
        // Out of order: after a refused `DATA`, after another refused chunk, and with no transaction.
        (
            Outcome::Stored,
            vec![first, flight(1, "DATA\r\n")],
            small.clone(),
            "503 5.5.1",
        ),
        (
            Outcome::Stored,
            vec![
                flight(1, "RSET\r\n"),
                flight(1, "MAIL FROM:<>\r\n"),
                refused_first,
            ],
            small.clone(),
            "503 5.5.1",
        ),
        (
            Outcome::Stored,
            vec![flight(1, "RSET\r\n")],
            small.clone(),
            "503 5.5.1",
        ),
    ] {
        let at = 4 + before.len();
        let mut flights = opened(before);
        // The next message in the same read as the end of the chunk.
        let mut bytes = chunk;
        bytes.extend(b"MAIL FROM:<>\r\nRCPT TO:<next@x>\r\nBDAT 4 LAST\r\nnext");
        flights.push(flight(4, bytes));
        let run = Run {
            outcome,
            ..Run::new()
        };
        let world = run_with(run, flights, &[usize::MAX]);
        let replies = world.replies();
        assert_eq!(replies[at..at + 3], [reply, "250 2.1.0", "250 2.1.5"]);
        assert_eq!(replies.len(), at + 4, "{replies:?}");
        let inner = world.lock();
        assert!(inner.envelopes.iter().all(|one| one.sender != b"forged@x"));
        assert_eq!(inner.envelopes.last().unwrap().recipients, [b"next@x"]);
        let next = "next".to_owned();
        assert_eq!(
            inner.seen.last().unwrap(),
            &match outcome {
                Outcome::Stored => Seen::Stored(next),
                _ => Seen::NotStored(next),
            }
        );
    }
}

/// SCR-107, R8.
#[test]
fn a_message_of_no_bytes_is_refused() {
    const EMPTY: &str = "554 5.6.0 message is empty";
    for (then, replies) in [
        (
            vec![flight(1, "DATA\r\n"), body(".\r\n")],
            vec!["354 Start mail input", EMPTY],
        ),
        (vec![flight(1, "BDAT 0 LAST\r\n")], vec![EMPTY]),
        (
            vec![flight(1, "BDAT 0\r\n"), flight(1, "BDAT 0 LAST\r\n")],
            vec!["250 2.0.0", EMPTY],
        ),
    ] {
        let mut flights = opened(then);
        // The transaction is over, and the next message is stored: a last chunk of 0 bytes behind bytes too.
        flights.extend(lines(&["DATA", "MAIL FROM:<>", "RCPT TO:<b@example.com>"]));
        flights.extend([flight(1, "BDAT 2\r\nHi"), flight(1, "BDAT 0 LAST\r\n")]);
        let world = run(flights);
        let got = world.replies();
        assert_eq!(got[4..4 + replies.len()], replies[..]);
        assert_eq!(
            got[4 + replies.len()..],
            [
                "503 5.5.1",
                "250 2.1.0",
                "250 2.1.5",
                "250 2.0.0",
                "250 2.6.0"
            ]
        );
        // `end` was not called for the empty one.
        assert_eq!(
            world.seen(),
            [
                Seen::Begin,
                Seen::Abandoned(String::new()),
                Seen::Begin,
                Seen::Stored("Hi".into())
            ]
        );
    }
    // Each of them is one of the three.
    let mut flights = lines(&["EHLO a"]);
    for _ in 0..3 {
        flights.extend(lines(&[
            "MAIL FROM:<>",
            "RCPT TO:<b@example.com>",
            "BDAT 0 LAST",
        ]));
    }
    flights.extend(lines(&["MAIL FROM:<>"]));
    let replies = run(flights).replies();
    assert_eq!(replies.iter().filter(|reply| *reply == EMPTY).count(), 3);
    assert_eq!(replies.last().unwrap(), "421 4.3.2 edge.example");
}
