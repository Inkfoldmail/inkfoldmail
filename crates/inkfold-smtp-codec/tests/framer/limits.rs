//! Every limit, just below it and just above it, whole and in pieces.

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
fn inv_5_data_holds_at_most_its_budget() {
    // Neither the stuffed dot nor the last line counts (RFC 1870 section 5).
    let data = "..a\r\nbc\r\n.\r\n";
    let text = r"message .a\r\nbc\r\n";
    assert_run(8, &["DATA\r\n", data], &["DATA", text, "end of data"]);
    assert_run(
        7,
        &["DATA\r\n", data],
        &["DATA", r"message .a\r\nbc", "error: OverBudget"],
    );
    assert_run(
        6,
        &["DATA\r\n", data],
        &["DATA", r"message .a\r\nbc", "error: OverBudget"],
    );
    assert_run(
        5,
        &["DATA\r\n", data],
        &["DATA", r"message .a\r\nb", "error: OverBudget"],
    );
    assert_run(0, &["DATA\r\n", ".\r\n"], &["DATA", "end of data"]);
    assert_run(0, &["DATA\r\n", "a"], &["DATA", "error: OverBudget"]);
}

#[test]
fn inv_5_the_chunks_of_a_message_share_its_budget() {
    let two = "BDAT 4\r\nabcdBDAT 3 LAST\r\nefg";
    let first = ["BDAT 4", "message abcd", "end of chunk"];
    let all = [
        &first[..],
        &["BDAT 3 LAST", "message efg", "end of last chunk"],
    ]
    .concat();
    assert_run(7, &[two], &all);
    // Refused when it is announced, before any of it is taken.
    assert_run(6, &[two], &[&first[..], &["error: OverBudget"]].concat());
    assert_run(4, &["BDAT 5 LAST\r\nabcde"], &["error: OverBudget"]);
}

#[test]
fn a_chunk_size_that_overflows_is_over_budget() {
    let max = usize::MAX.to_string();
    let above = format!("{}6", &max[..max.len() - 1]);
    for size in [&max, &above, "99999999999999999999999999"] {
        let input = format!("BDAT {size}\r\n");
        assert_run(usize::MAX - 1, &[&input], &["error: OverBudget"]);
    }
    let input = format!("BDAT {max}\r\na");
    assert_run(
        usize::MAX,
        &[&input],
        &[&format!("BDAT {max}"), "message a"],
    );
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
        assert_eq!(
            log.last().map(String::as_str),
            Some("error: OverBudget"),
            "{command}"
        );
    }
}
