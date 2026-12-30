//! One table for each rule. Every row is also cut at every byte.

use inkfold_smtp_codec::{Budget, REPLY_LINE, ReplyError, ReplyReader};

use crate::run::{expected, run};

const PLENTY: usize = 1 << 16;

/// Checks a reply in one piece, in two pieces cut at every byte, and byte by byte.
fn check_within(bytes: usize, lines: usize, input: &[u8], log: &[&str]) {
    let shown = input.escape_ascii();
    assert_eq!(run(bytes, lines, input, &[]), log, "{shown}");
    assert_eq!(expected(bytes, lines, input), log, "reference: {shown}");
    for at in 1..input.len() {
        let cut = run(bytes, lines, input, &[at, input.len()]);
        assert_eq!(cut, log, "{shown} cut at {at}");
    }
    assert_eq!(run(bytes, lines, input, &[1]), log, "{shown} by bytes");
}

fn check(input: &[u8], log: &[&str]) {
    check_within(PLENTY, PLENTY, input, log);
}

#[test]
fn a_reply_of_one_line() {
    check(b"250 OK\r\n", &["250. OK"]);
    check(b"354 go on\r\n", &["354. go on"]);
    // RFC 5321 section 4.2: the text may be missing, with or without the space.
    check(b"250 \r\n", &["250. "]);
    check(b"250\r\n", &["250. "]);
    check(b"", &[]);
    check(b"250 OK", &[]);
    check(b"250 OK\r", &[]);
}

#[test]
fn a_reply_of_several_lines() {
    // The example of RFC 5321 section 4.2.1.
    check(
        b"250-First line\r\n250-Second line\r\n250-234 Text beginning with numbers\r\n250 The last line\r\n",
        &[
            "250+ First line",
            "250+ Second line",
            "250+ 234 Text beginning with numbers",
            "250. The last line",
        ],
    );
    check(b"250-\r\n250\r\n", &["250+ ", "250. "]);
    check(b"250-not over\r\n", &["250+ not over"]);
}

#[test]
fn a_code_outside_200_to_599_is_refused() {
    for (line, log) in [
        ("200 a", "200. a"),
        ("599 a", "599. a"),
        // Not in the grammar of RFC 5321, but its section 4.2 has a client go by the first digit.
        ("299 a", "299. a"),
        ("199 a", "error: BadCode, 0 unread"),
        ("600 a", "error: BadCode, 0 unread"),
        ("000 a", "error: BadCode, 0 unread"),
        ("999 a", "error: BadCode, 0 unread"),
    ] {
        check(format!("{line}\r\n").as_bytes(), &[log]);
    }
}

#[test]
fn a_line_without_a_code_is_refused() {
    for line in [
        "",
        "2",
        "25",
        "25 ok",
        "2500 ok",
        "250ok",
        "250\tok",
        "250_ok",
        " 250 ok",
        "+25 ok",
        "2a0 ok",
        "25a ok",
        "a50 ok",
        "25: ok",
        "2/0 ok",
        "-",
        "HTTP/1.1 200 OK",
    ] {
        let line = format!("{line}\r\n");
        check(line.as_bytes(), &["error: BadCode, 0 unread"]);
        check(
            format!("250-a\r\n{line}").as_bytes(),
            &["250+ a", "error: BadCode, 0 unread"],
        );
    }
}

#[test]
fn lines_with_different_codes_are_refused() {
    let log = &["250+ a", "error: MixedCodes, 0 unread"];
    check(b"250-a\r\n251 b\r\n", log);
    check(b"250-a\r\n550 b\r\n", log);
    check(b"250-a\r\n251-b\r\n", log);
    check(
        b"250-a\r\n250-b\r\n350 c\r\n250 d\r\n",
        &["250+ a", "250+ b", "error: MixedCodes, 7 unread"],
    );
}

#[test]
fn a_bare_cr_or_lf_is_refused() {
    for (input, log) in [
        ("250 a\n", "error: BareLf, 1 unread"),
        ("\n", "error: BareLf, 1 unread"),
        ("250 a\nb\r\n", "error: BareLf, 4 unread"),
        ("250 a\rb\r\n", "error: BareCr, 3 unread"),
        ("250 a\r\r\n", "error: BareCr, 2 unread"),
        ("\r\r", "error: BareCr, 1 unread"),
    ] {
        check(input.as_bytes(), &[log]);
    }
    check(
        b"250-a\r\n\n250 b\r\n",
        &["250+ a", "error: BareLf, 8 unread"],
    );
}

#[test]
fn a_line_has_512_bytes_at_most() {
    assert_eq!(REPLY_LINE, 512);
    let line = |length: usize| format!("250 {}\r\n", "x".repeat(length - 6));
    for length in [511, 512] {
        let text = format!("250. {}", "x".repeat(length - 6));
        check(line(length).as_bytes(), &[&text]);
    }
    // Refused at the first byte that leaves no room for the CRLF.
    check(line(513).as_bytes(), &["error: LineTooLong, 3 unread"]);
    check(line(600).as_bytes(), &["error: LineTooLong, 90 unread"]);
    // The room is that of one line, not of the reply.
    let long = format!("250-{}\r\n", "x".repeat(506));
    let shown = format!("250+ {}", "x".repeat(506));
    let reply = [&*long, &long, "250 b\r\n"].concat();
    check(reply.as_bytes(), &[&shown, &shown, "250. b"]);
}

#[test]
fn a_reply_keeps_to_its_bytes() {
    let reply = b"250-a\r\n250 b\r\n";
    check_within(15, 9, reply, &["250+ a", "250. b"]);
    check_within(14, 9, reply, &["250+ a", "250. b"]);
    check_within(13, 9, reply, &["250+ a", "error: OverBudget, 1 unread"]);
    check_within(7, 9, reply, &["250+ a", "error: OverBudget, 7 unread"]);
    check_within(0, 9, reply, &["error: OverBudget, 14 unread"]);
    check_within(0, 9, b"", &[]);
    // The first byte that cannot be taken decides, however the bytes were cut.
    let long = [b'2'; 600];
    check_within(510, 9, &long, &["error: OverBudget, 90 unread"]);
    check_within(511, 9, &long, &["error: LineTooLong, 90 unread"]);
    check_within(3, 9, b"250\n", &["error: OverBudget, 1 unread"]);
    check_within(4, 9, b"250\n", &["error: BareLf, 1 unread"]);
}

#[test]
fn a_reply_keeps_to_its_lines() {
    let reply = b"250-a\r\n250-b\r\n250 c\r\n";
    let whole = &["250+ a", "250+ b", "250. c"];
    check_within(PLENTY, 4, reply, whole);
    check_within(PLENTY, 3, reply, whole);
    check_within(
        PLENTY,
        2,
        reply,
        &["250+ a", "250+ b", "error: OverBudget, 0 unread"],
    );
    check_within(PLENTY, 0, reply, &["error: OverBudget, 14 unread"]);
    // The budget comes before the code.
    check_within(PLENTY, 0, b"999 a\r\n", &["error: OverBudget, 0 unread"]);
}

#[test]
fn an_enhanced_code_is_found() {
    for (line, log) in [
        ("250 2.1.5 fine", "250. [2.1.5] 2.1.5 fine"),
        ("451 4.7.1 later", "451. [4.7.1] 4.7.1 later"),
        ("550-5.1.1 nobody", "550+ [5.1.1] 5.1.1 nobody"),
        ("250 2.0.0", "250. [2.0.0] 2.0.0"),
        ("550 5.999.999 a", "550. [5.999.999] 5.999.999 a"),
        ("550 5.10.20  a", "550. [5.10.20] 5.10.20  a"),
    ] {
        check(format!("{line}\r\n").as_bytes(), &[log]);
    }
}

#[test]
fn what_is_no_enhanced_code_is_only_text() {
    for line in [
        "250 5.1.1 a",
        "550 2.1.1 a",
        "354 3.1.1 a",
        "354 2.1.1 a",
        "550 5.1 a",
        "550 5.1.1.1 a",
        "550 5.1.1a",
        "550 5.1.1\ta",
        "550 5.1.1000 a",
        "550 5.1000.1 a",
        "550 5.01.1 a",
        "550 5.1.00 a",
        "550 5..1 a",
        "550 5.1. a",
        "550 .1.1 a",
        "550 5.+1.1 a",
        "550 55.1.1 a",
        "550  5.1.1 a",
        "550 5,1.1 a",
        "550 5.1,1 a",
        "550 5",
        "550 5.",
        "550 5.1",
        "550 05.1.1 a",
    ] {
        let log = format!("{}. {}", &line[..3], line.as_bytes()[4..].escape_ascii());
        check(format!("{line}\r\n").as_bytes(), &[&log]);
    }
}

#[test]
fn a_text_may_hold_any_byte_but_cr_and_lf() {
    for byte in (0..=u8::MAX).filter(|byte| !b"\r\n".contains(byte)) {
        let log = format!("250. a{}b", [byte].escape_ascii());
        check(&[b"250 a", &[byte][..], b"b\r\n"].concat(), &[&log]);
    }
}

#[test]
fn bytes_behind_the_reply_are_reported_and_kept() {
    check(
        b"220 go ahead\r\n250 injected\r\n",
        &["220. go ahead", "error: BytesBehind, 14 unread"],
    );
    check(b"220\r\n\0", &["220. ", "error: BytesBehind, 1 unread"]);

    let mut reader = ReplyReader::new(Budget::new(PLENTY), Budget::new(PLENTY));
    let mut input = &b"220 go ahead\r\n250 injected\r\n"[..];
    assert!(matches!(reader.next(&mut input), Ok(Some(line)) if !line.more));
    assert_eq!(input, b"250 injected\r\n");
    assert_eq!(reader.next(&mut input).err(), Some(ReplyError::BytesBehind));
    assert_eq!(input, b"250 injected\r\n");

    // Without them, the reader is content for as long as it is asked.
    let mut reader = ReplyReader::new(Budget::new(PLENTY), Budget::new(PLENTY));
    assert!(matches!(reader.next(&mut &b"220\r\n"[..]), Ok(Some(_))));
    for _ in 0..3 {
        assert!(matches!(reader.next(&mut &b""[..]), Ok(None)));
    }
    assert!(reader.next(&mut &b"x"[..]).is_err());
}

/// The replies to pipelined commands: a new reader for each, on the same input.
#[test]
fn the_next_reader_goes_on_where_the_last_one_stopped() {
    let mut input = &b"250 a\r\n550-b\r\n550 c\r\n354 d\r\n"[..];
    let mut codes = Vec::new();
    while !input.is_empty() {
        let before = input.len();
        let mut reader = ReplyReader::new(Budget::new(14), Budget::new(2));
        while let Some(line) = reader.next(&mut input).unwrap() {
            codes.push(line.code);
            if !line.more {
                break;
            }
        }
        assert!(input.len() < before, "a reader that takes nothing");
    }
    assert_eq!(codes, [250, 550, 550, 354]);
}

#[test]
fn a_caller_finds_the_extensions_of_ehlo() {
    let mut input = &b"250-mx.example.org hello\r\n250-size 1000\r\n250-8BITMIME\r\n250-StartTLS\r\n250-SMTPUTF8\r\n250 REQUIRETLS\r\n"[..];
    let mut reader = ReplyReader::new(Budget::new(PLENTY), Budget::new(PLENTY));
    let mut found = Vec::new();
    while let Some(line) = reader.next(&mut input).unwrap() {
        found.push(line.text.to_ascii_uppercase());
    }
    // The first line names the server and is no extension.
    let extensions = [
        "SIZE 1000",
        "8BITMIME",
        "STARTTLS",
        "SMTPUTF8",
        "REQUIRETLS",
    ];
    assert_eq!(found[1..], extensions.map(|line| line.as_bytes().to_vec()));
}

#[test]
fn an_error_says_what_was_wrong_and_quotes_nothing() {
    for (error, shown) in [
        (ReplyError::BareLf, "bare LF"),
        (ReplyError::BareCr, "bare CR"),
        (ReplyError::LineTooLong, "reply line too long"),
        (ReplyError::OverBudget, "reply over its budget"),
        (ReplyError::BadCode, "reply line without a valid code"),
        (ReplyError::MixedCodes, "reply with different codes"),
        (ReplyError::BytesBehind, "bytes behind the reply"),
    ] {
        assert_eq!(error.to_string(), shown);
    }
}
