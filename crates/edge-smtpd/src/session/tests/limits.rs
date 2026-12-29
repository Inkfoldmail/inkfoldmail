//! Every limit, just below, at and just above.

use super::fakes::{
    FakeTls, Flight, NoTls, PEER, Run, Script, Seen, World, body, flight, lines, paused, run,
    run_tls, run_with, settings,
};
use crate::envelope::MESSAGE_BYTES;
use crate::ports::Outcome;

const OPEN: [&str; 3] = ["EHLO a", "MAIL FROM:<>", "RCPT TO:<b@example.com>"];

#[test]
fn inv_5_a_hundred_recipients_and_no_more() {
    for sent in [99, 100, 101] {
        let mut flights = lines(&["EHLO a", "MAIL FROM:<>"]);
        for n in 0..sent {
            // Refused ones don't count, and the same path twice does.
            flights.extend(lines(&["RCPT TO:<unknown@x>", "RCPT TO:<b@example.com>"]));
            if n == 99 {
                flights.extend(lines(&["RCPT TO:<unknown@x> A=B"]));
            }
        }
        if sent > 100 {
            flights.extend(lines(&["RCPT TO:<Postmaster>"]));
        }
        flights.push(flight(1, "DATA\r\n"));
        flights.push(body("Hi\r\n.\r\n"));
        let world = run(flights);
        let count = |code: &str| {
            world
                .replies()
                .iter()
                .filter(|reply| *reply == code)
                .count()
        };
        assert_eq!(count("250 2.1.5"), sent.min(100));
        // The unknown one, the good one and `Postmaster` after the hundredth: `Recipients` is not asked.
        assert_eq!(count("452 4.5.3"), if sent > 100 { 3 } else { 0 });
        assert_eq!(world.lock().looked_up.len(), 2 * sent.min(100));
        assert_eq!(count("555 5.5.4"), usize::from(sent >= 100));
        assert_eq!(count("250 2.6.0"), 1);
        assert_eq!(world.lock().envelopes[0].recipients.len(), sent.min(100));
    }
}

/// A message of `size` bytes and the replies to it, after which the session goes on.
fn by_data(size: usize) -> World {
    let mut content = vec![b'a'; size - 2];
    content.extend(b"\r\n.\r\n");
    let mut flights = lines(&OPEN);
    flights.extend([flight(1, "DATA\r\n"), body(content), flight(1, "NOOP\r\n")]);
    run(flights)
}

fn chunk(size: usize, last: &str) -> Flight {
    let mut bytes = format!("BDAT {size}{last}\r\n").into_bytes();
    bytes.resize(bytes.len() + size, b'a');
    flight(1, bytes)
}

fn in_chunks(chunks: impl IntoIterator<Item = Flight>) -> World {
    let mut flights = lines(&OPEN);
    flights.extend(chunks);
    flights.push(flight(1, "NOOP\r\n"));
    run(flights)
}

#[test]
fn inv_5_the_largest_message_by_data() {
    let world = by_data(MESSAGE_BYTES);
    assert_eq!(world.replies()[5..], ["250 2.6.0", "250 2.0.0"]);
    assert_eq!(world.lock().lengths, [52_428_800]);
}

#[test]
fn inv_5_one_byte_more_by_data() {
    let world = by_data(MESSAGE_BYTES + 1);
    assert_eq!(world.replies()[5..], ["552 5.3.4", "250 2.0.0"]);
    assert!(matches!(&*world.seen(), [Seen::Begin, Seen::Abandoned(_)]));
}

/// The limit handed on, and then as much dropped, the last line of three bytes included (rule 7).
#[test]
fn inv_5_the_most_that_is_dropped_of_a_message_by_data() {
    let most = by_data(2 * MESSAGE_BYTES - 3);
    assert_eq!(most.replies()[5..], ["552 5.3.4", "250 2.0.0"]);
    let more = by_data(2 * MESSAGE_BYTES - 2);
    assert_eq!(more.replies()[5..], ["552 5.3.4"]);
}

#[test]
fn inv_5_the_largest_message_in_chunks() {
    let world = in_chunks([chunk(MESSAGE_BYTES, " LAST")]);
    assert_eq!(world.replies()[4..], ["250 2.6.0", "250 2.0.0"]);
    let world = in_chunks([chunk(1, ""), chunk(MESSAGE_BYTES - 1, " LAST")]);
    assert_eq!(
        world.replies()[4..],
        ["250 2.0.0", "250 2.6.0", "250 2.0.0"]
    );
    assert_eq!(world.lock().lengths, [52_428_800]);
}

#[test]
fn inv_5_one_byte_more_in_chunks() {
    let after = [
        chunk(1, " LAST"),
        flight(1, "MAIL FROM:<>\r\n"),
        flight(1, "RCPT TO:<b@x>\r\n"),
        // The refused bytes don't count for the next message.
        chunk(MESSAGE_BYTES, " LAST"),
    ];
    let mut chunks = vec![chunk(2, ""), chunk(MESSAGE_BYTES - 1, "")];
    chunks.extend(after);
    let world = in_chunks(chunks);
    assert_eq!(
        world.replies()[4..],
        [
            "250 2.0.0",
            "552 5.3.4",
            "503 5.5.1",
            "250 2.1.0",
            "250 2.1.5",
            "250 2.6.0",
            "250 2.0.0",
        ]
    );
    assert_eq!(world.lock().seen[1], Seen::Abandoned("aa".into()));
}

/// One chunk above the limit is refused whole, and its last byte is one too many. It is refused for its
/// size, so the reply is permanent.
#[test]
fn inv_5_the_most_that_is_dropped_of_a_chunk() {
    let world = in_chunks([chunk(MESSAGE_BYTES + 1, " LAST")]);
    assert_eq!(world.replies()[4..], ["552 5.3.4"]);
    // Above 32 bits it is followed as far, and never read as commands.
    let mut endless = b"BDAT 4294967301 LAST\r\n".to_vec();
    endless.extend(b"NOOP\r\n");
    endless.resize(endless.len() + MESSAGE_BYTES, b'a');
    let world = in_chunks([flight(1, endless)]);
    assert_eq!(world.replies()[4..], ["552 5.3.4"]);
    assert_eq!(world.stored(), 0);
}

#[test]
fn inv_5_chunks_out_of_place_are_dropped_up_to_the_limit() {
    let world = run(vec![
        chunk(MESSAGE_BYTES - 1, ""),
        chunk(1, ""),
        chunk(1, ""),
    ]);
    assert_eq!(
        world.replies()[1..],
        ["503 5.5.1", "503 5.5.1", "421 4.3.0 edge.example"]
    );
}

/// One count for the session: nothing starts it again, and what is accepted does not add to it.
#[test]
fn inv_5_the_count_of_dropped_bytes_is_never_reset() {
    let mut secure = lines(&OPEN);
    // The framer's own budget is whole again, and stuffed dots of an accepted message don't count.
    secure.extend([chunk(MESSAGE_BYTES, " LAST")]);
    secure.extend(lines(&["MAIL FROM:<>", "RCPT TO:<b@x>", "DATA"]));
    secure.push(body("..\r\n..\r\n.\r\n"));
    secure.extend(lines(&["HELO a", "RSET", "MAIL FROM:<>"]));
    secure.extend([chunk(1, ""), chunk(0, " LAST")]);
    for (size, reply) in [
        (1, "421 4.3.0 edge.example"),
        (MESSAGE_BYTES + 1, "552 5.3.4"),
    ] {
        let mut secure = secure.clone();
        // The first is out of place, the second refused for its size.
        if size > 1 {
            secure.extend(lines(&OPEN));
        }
        secure.push(chunk(size, " LAST"));
        let world = run_tls(vec![chunk(MESSAGE_BYTES - 1, "")], secure);
        assert_eq!(
            world.replies()[2..],
            ["503 5.5.1", "220 Ready to start TLS"]
        );
        let replies = world.secure_replies();
        assert_eq!(world.stored(), 2);
        assert_eq!(replies[11..13], ["503 5.5.1", "503 5.5.1"]);
        assert_eq!(replies.last().unwrap(), reply);
        assert_eq!(replies.len(), if size > 1 { 17 } else { 14 });
    }
}

#[test]
fn inv_5_three_messages_and_no_fourth() {
    let transaction = |rest: Vec<Flight>| {
        let mut flights = lines(&["MAIL FROM:<>", "RCPT TO:<b@x>"]);
        flights.extend(rest);
        flights
    };
    let stored = || transaction(vec![chunk(1, " LAST")]);
    let mut flights = lines(&["EHLO a"]);
    // These don't count: no `DATA` and no chunk was accepted.
    for _ in 0..4 {
        flights.extend(lines(&["MAIL FROM:<>", "BDAT 0", "RSET"]));
        flights.extend(transaction(lines(&["RSET"])));
    }
    flights.extend(stored());
    flights.extend(transaction(vec![flight(1, "DATA\r\n"), body(".\r\n")]));
    // One that is given up counts.
    flights.extend(transaction(vec![chunk(1, ""), flight(1, "RSET\r\n")]));
    flights.push(flight(1, "NOOP\r\n"));
    flights.extend(lines(&["MAIL FROM:<@bad>", "NOOP"]));
    let world = run(flights);
    let replies = world.replies();
    assert_eq!(
        replies[replies.len() - 2..],
        ["250 2.0.0", "421 4.3.2 edge.example"]
    );
    assert_eq!(world.stored(), 2);
    assert_eq!(world.lock().envelopes.len(), 3);
}

#[test]
fn inv_5_a_sixth_session_of_a_network_is_turned_away() {
    paused(async {
        let settings = settings();
        let serve = |flights: &[&str]| {
            let run = Run::new();
            let script = Script::new(&run.world, lines(flights));
            (run, script)
        };
        let places: Vec<_> = (0..5).map(|_| settings.admission.enter(PEER)).collect();
        let (run, script) = serve(&["NOOP"]);
        let world = run
            .serve_from(
                &settings,
                PEER,
                script,
                &mut NoTls(std::marker::PhantomData),
            )
            .await;
        assert_eq!(world.replies(), ["421 4.3.2 edge.example"]);
        drop(places);
        // A place is free again after a session, and after one that was dropped half-way.
        for _ in 0..6 {
            let (run, script) = serve(&["NOOP"]);
            let world = run
                .serve_from(&settings, PEER, script, &mut FakeTls(None))
                .await;
            assert_eq!(world.replies().len(), 2);
            let (run, _) = serve(&[]);
            let world = run.world.clone();
            let (_client, stream) = tokio::io::duplex(64);
            let mut no_tls = NoTls(std::marker::PhantomData);
            let session = run.serve_from(&settings, PEER, stream, &mut no_tls);
            let waited = tokio::time::timeout(std::time::Duration::from_secs(1), session).await;
            assert!(waited.is_err(), "still open when it is dropped");
            assert_eq!(world.seen(), []);
        }
    });
}

/// Replies are written out as they pile up, not kept until the read is answered.
#[test]
fn inv_5_many_commands_in_one_read_pile_up_few_replies() {
    let count = 2_000;
    let world = run(vec![flight(count, b"EHLO a\r\n".repeat(count))]);
    assert_eq!(world.replies().len(), count + 1);
    assert!(world.lock().longest_write <= 1024 + 200);
}

#[test]
fn inv_5_a_line_above_512_bytes_ends_the_session() {
    let line = |length: usize| format!("NOOP {}\r\n", "a".repeat(length - 7));
    let world = run(vec![
        flight(1, line(512)),
        flight(1, line(513)),
        flight(1, "NOOP\r\n"),
    ]);
    assert_eq!(world.replies()[1..], ["250 2.0.0", "500 5.5.2"]);
}

/// Without what grows: up to 1,024 bytes of replies and one more, and 101 paths of at most 500 bytes.
#[test]
fn inv_5_a_session_takes_a_fixed_amount_of_memory() {
    let run = Run::new();
    let script = Script::new(&run.world, vec![]);
    let size = size_of_val(&run.serve(script, FakeTls(None)));
    assert!(size < 16 * 1024, "{size} bytes");
}

/// Rule 6: `EHLO` and `HELO` in the place of `RSET` give the next message its full budget.
#[test]
fn inv_5_a_new_greeting_forgets_a_chunk_that_did_not_fit() {
    for (greeting, small) in [("EHLO b", true), ("HELO b", false)] {
        let mut chunks = vec![chunk(2, ""), chunk(MESSAGE_BYTES - 1, "")];
        chunks.extend(lines(&[greeting, "MAIL FROM:<>", "RCPT TO:<b@x>"]));
        if small {
            chunks.push(chunk(5, " LAST"));
        } else {
            chunks.extend([flight(1, "DATA\r\n"), body("Hi\r\n.\r\n")]);
        }
        let world = in_chunks(chunks);
        let replies = world.replies();
        assert_eq!(replies[5], "552 5.3.4");
        assert_eq!(replies[7..9], ["250 2.1.0", "250 2.1.5"], "{greeting}");
        assert_eq!(replies[replies.len() - 2], "250 2.6.0", "{greeting}");
    }
}

/// Rule 7: a chunk that is refused only at its end counts as dropped, by its own size.
#[test]
fn inv_5_what_the_store_refuses_at_the_end_counts_as_dropped() {
    for (outcome, reply) in [
        (Outcome::NoKey, "451 4.7.0"),
        (Outcome::NoRoom, "452 4.3.1"),
    ] {
        for (last, expected) in [
            (0, &[reply, "250 2.0.0"][..]),
            (1, &["421 4.3.0 edge.example"]),
        ] {
            let mut flights = lines(&OPEN);
            // The accepted first chunk is not counted, the last one is.
            flights.extend([chunk(3, ""), chunk(MESSAGE_BYTES - 5, " LAST")]);
            flights.extend(lines(&OPEN[1..]));
            // By `DATA`: five bytes, or six. The last line is no part of the message.
            flights.push(flight(1, "DATA\r\n"));
            flights.push(body(format!("{}Hi!\r\n.\r\n", "a".repeat(last))));
            flights.push(flight(1, "NOOP\r\n"));
            let run = Run {
                outcome,
                ..Run::new()
            };
            let world = run_with(run, flights, &[usize::MAX]);
            assert_eq!(world.replies()[4..6], ["250 2.0.0", reply]);
            assert_eq!(world.replies()[9..], *expected);
        }
    }
}
