//! Every limit, just below it and just above it, whole and in pieces.

use inkfold_smtp_codec::{Budget, Codec, Event};

use crate::session::run;

fn assert_run(budget: usize, flights: &[&str], expected: &[&str]) {
    let flights: Vec<&[u8]> = flights.iter().map(|flight| flight.as_bytes()).collect();
    for size in [usize::MAX, 1, 2, 3, 7, 511, 512, 513] {
        assert_eq!(
            run(budget, &flights, &[size]),
            expected,
            "budget {budget}, pieces of {size}"
        );
    }
}

#[test]
fn inv_5_a_command_line_is_at_most_512_bytes_with_its_crlf() {
    let line = |length: usize| format!("NOOP {}\r\n", "x".repeat(length - 7));
    assert_eq!(line(512).len(), 512);
    // Two in a row: each line has the whole limit.
    assert_run(0, &[&line(512).repeat(2)], &["NOOP", "NOOP"]);
    for length in [513, 514, 600] {
        assert_run(0, &[&line(length)], &["error: LineTooLong"]);
    }
    assert_run(0, &[&"x".repeat(512)], &[]);
    assert_run(0, &[&"x".repeat(513)], &["error: LineTooLong"]);
}

#[test]
fn inv_5_data_hands_out_at_most_its_budget() {
    // Neither the stuffed dot nor the last line counts (RFC 1870 section 5).
    let flights = ["DATA\r\n", "..a\r\nbc\r\n.\r\nNOOP\r\n"];
    assert_run(
        8,
        &flights,
        &["DATA", r"message .a\r\nbc\r\n", "end of data", "NOOP"],
    );
    // Past the budget nothing more is handed out, not even half a CRLF, and the framing goes on.
    for (budget, text) in [
        (7, r"message .a\r\nbc"),
        (6, r"message .a\r\nbc"),
        (5, r"message .a\r\nb"),
        (4, r"message .a\r\n"),
        (3, r"message .a"),
        (1, r"message ."),
    ] {
        assert_run(
            budget,
            &flights,
            &["DATA", text, "over budget", "end of data", "NOOP"],
        );
    }
    assert_run(0, &flights, &["DATA", "over budget", "end of data", "NOOP"]);
    assert_run(0, &["DATA\r\n", ".\r\n"], &["DATA", "end of data"]);
}

#[test]
fn inv_5_the_chunks_of_a_message_share_its_budget() {
    let two = "BDAT 4\r\nabcdBDAT 3 LAST\r\nefgNOOP\r\n";
    let first = ["BDAT 4", "message abcd", "end of chunk", "BDAT 3 LAST"];
    let all = [&first[..], &["message efg", "end of last chunk", "NOOP"]].concat();
    assert_run(7, &[two], &all);
    // Refused when it is announced: none of the chunk is handed out.
    let over = [&first[..], &["over budget", "end of last chunk", "NOOP"]].concat();
    assert_run(6, &[two], &over);
    // A later chunk that would fit is still part of the message that did not, and says so again.
    let expected = [
        "BDAT 5",
        "over budget",
        "end of chunk",
        "BDAT 1",
        "over budget",
        "end of chunk",
    ];
    assert_run(4, &["BDAT 5\r\nabcdeBDAT 1\r\nf"], &expected);
}

/// A message over its budget is still framed as strictly as any other.
#[test]
fn a_bare_ending_past_the_budget_is_an_error() {
    for (bad, error) in [
        ("\n", "error: BareLf"),
        ("\r.", "error: BareCr"),
        ("\r\n.\n", "error: BareLf"),
    ] {
        let data = format!("abc{bad}\r\n.\r\n");
        assert_run(
            1,
            &["DATA\r\n", &data],
            &["DATA", "message a", "over budget", error],
        );
        let chunk = format!("BDAT 9 LAST\r\nabc{bad}\r\n\r\n\r\n");
        assert_run(1, &[&chunk], &["BDAT 9 LAST", "over budget", error]);
    }
}

#[test]
fn the_largest_size_that_can_be_counted_is_a_size() {
    let max = usize::MAX.to_string();
    let announced = format!("BDAT {max}");
    assert_run(
        usize::MAX,
        &[&format!("{announced}\r\na")],
        &[&announced, "message a"],
    );
    assert_run(
        9,
        &[&format!("{announced}\r\na")],
        &[&announced, "over budget"],
    );
    let above = format!("BDAT {}6\r\n", &max[..max.len() - 1]);
    assert_run(9, &[&above], &["error: BadChunkSize"]);
}

/// The size that B5.1 allows, passed through in network-sized pieces.
#[test]
fn a_message_of_52_428_800_bytes_fits_and_one_byte_more_does_not() {
    const LIMIT: usize = 52_428_800;
    let line = [&[b'x'; 126][..], b"\r\n"].concat();
    let piece = line.repeat(512);
    for extra in [0, 1] {
        let mut codec = Codec::new(Budget::new(LIMIT));
        let announce = format!("BDAT {} LAST\r\n", LIMIT + extra);
        // The whole message by DATA, and only the announcement by BDAT.
        assert_eq!(count(&mut codec, b"DATA\r\n"), (0, false, false));
        assert_eq!(codec.accept(b""), Ok(()));
        let mut handed = 0;
        for _ in 0..LIMIT / piece.len() - 1 {
            handed += count(&mut codec, &piece).0;
        }
        let tail = [&vec![b'x'; piece.len() - 2 + extra][..], b"\r\n"].concat();
        let (last, over, _) = count(&mut codec, &tail);
        assert_eq!((handed + last, over), (LIMIT - extra, extra == 1));
        assert_eq!(count(&mut codec, b".\r\n"), (0, false, true));

        let mut codec = Codec::new(Budget::new(LIMIT));
        assert_eq!(
            count(&mut codec, announce.as_bytes()),
            (0, extra == 1, false)
        );
    }
}

/// Message bytes handed out, whether the budget ran out, and whether the message ended.
fn count(codec: &mut Codec, mut input: &[u8]) -> (usize, bool, bool) {
    let (mut handed, mut over, mut ended) = (0, false, false);
    let mut events_left = 2 * input.len() + 2;
    while let Ok(Some(event)) = codec.next(&mut input) {
        assert!(events_left > 0, "events without end");
        events_left -= 1;
        match event {
            Event::Message(bytes) => handed += bytes.len(),
            Event::OverBudget => over = true,
            Event::EndOfData => ended = true,
            Event::Command(_) | Event::EndOfChunk { .. } => {}
        }
    }
    assert_eq!(input, []);
    (handed, over, ended)
}

#[test]
fn the_next_message_has_the_whole_budget_again() {
    let message = "BDAT 5 LAST\r\nabcde";
    let one = ["BDAT 5 LAST", "message abcde", "end of last chunk"];
    assert_run(5, &[&message.repeat(2)], &[one, one].concat());

    let data = ["DATA\r\n", "abc\r\n.\r\n", "DATA\r\n", "abc\r\n.\r\n"];
    let one = ["DATA", r"message abc\r\n", "end of data"];
    assert_run(5, &data, &[one, one].concat());

    let dropped = "BDAT 5\r\nabcdeRSET\r\nBDAT 5\r\nabcde";
    let one = ["BDAT 5", "message abcde", "end of chunk"];
    assert_run(5, &[dropped], &[&one[..], &["RSET"], &one].concat());

    // STARTTLS starts the session over.
    let before = "BDAT 5\r\nabcdeSTARTTLS\r\n";
    assert_run(
        5,
        &[before, "BDAT 5\r\nabcde"],
        &[&one[..], &["STARTTLS"], &one].concat(),
    );
}

/// The session may refuse any of these, and then the chunks before and after belong to one message.
#[test]
fn no_other_command_renews_the_budget() {
    for command in [
        "EHLO example.org",
        "HELO example.org",
        "MAIL FROM:<>",
        "NOOP",
        "RSET x",
    ] {
        let input = format!("BDAT 5\r\nabcde{command}\r\nBDAT 1\r\na");
        let log = run(5, &[input.as_bytes()], &[]);
        let expected = ["BDAT 1", "over budget", "end of chunk"].map(String::from);
        assert!(log.ends_with(&expected), "{command}: {log:?}");
    }
}

/// The session must refuse DATA here. If it does not, it still hears that nothing will come.
#[test]
fn data_after_chunks_over_the_budget_is_over_it_too() {
    let flights = ["BDAT 2\r\nabDATA\r\n", "a\r\n.\r\n"];
    let expected = [
        "BDAT 2",
        "over budget",
        "end of chunk",
        "DATA",
        "over budget",
        "end of data",
    ];
    assert_run(1, &flights, &expected);
}
