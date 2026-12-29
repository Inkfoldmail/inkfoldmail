//! What a command line is read as.

use crate::session::whole;

fn assert_lines(cases: &[(&str, &str)]) {
    for (line, expected) in cases {
        let input = format!("{line}\r\n");
        assert_eq!(whole(&[input.as_bytes()]), [*expected], "{line:?}");
    }
}

#[test]
fn every_command_of_b5_1_is_recognised_in_any_case() {
    assert_lines(&[
        ("EHLO mx.example.org", "EHLO mx.example.org"),
        ("eHlO [192.0.2.1]", "EHLO [192.0.2.1]"),
        ("helo mx.example.org", "HELO mx.example.org"),
        ("StartTLS", "STARTTLS"),
        ("mail from:<a@example.org>", "MAIL [a@example.org]"),
        ("Rcpt To:<b@example.org>", "RCPT [b@example.org]"),
        ("data", "DATA"),
        ("rset", "RSET"),
        ("noop", "NOOP"),
        ("NOOP any words", "NOOP"),
        ("quit", "QUIT"),
        ("vrfy someone", "VRFY"),
        ("VRFY", "VRFY"),
        ("expn list", "EXPN"),
        ("EXPN", "EXPN"),
    ]);
}

#[test]
fn an_unknown_command_is_not_an_error() {
    assert_lines(&[
        ("", "unknown"),
        (" NOOP", "unknown"),
        ("HELP", "unknown"),
        ("AUTH PLAIN AGEAYg==", "unknown"),
        ("NOOPS", "unknown"),
        ("STARTTLSX", "unknown"),
        ("NOOP\tx", "unknown"),
        ("NO\0OP", "unknown"),
        ("\u{e9}", "unknown"),
    ]);
    assert_eq!(whole(&[b"HELP\r\nNOOP\r\n"]), ["unknown", "NOOP"]);
}

#[test]
fn a_known_command_with_the_wrong_arguments_is_malformed() {
    assert_lines(&[
        ("EHLO", "malformed"),
        ("HELO", "malformed"),
        ("STARTTLS now", "malformed"),
        ("DATA now", "malformed"),
        ("RSET now", "malformed"),
        ("QUIT now", "malformed"),
        ("MAIL", "malformed"),
        ("RCPT", "malformed"),
    ]);
}

/// RFC 5321 section 4.1.1 asks servers to tolerate it.
#[test]
fn white_space_at_the_end_of_a_line_is_ignored() {
    assert_lines(&[
        ("NOOP ", "NOOP"),
        ("QUIT \t ", "QUIT"),
        ("DATA\t", "DATA"),
        ("EHLO ", "malformed"),
        ("EHLO example.org ", "EHLO example.org"),
        ("MAIL FROM:<a@example.org> ", "MAIL [a@example.org]"),
    ]);
}

#[test]
fn a_path_is_what_stands_between_the_angle_brackets() {
    assert_lines(&[
        ("MAIL FROM:<>", "MAIL []"),
        ("RCPT TO:<Postmaster>", "RCPT [Postmaster]"),
        (
            "RCPT TO:<\u{fc}@example.org>",
            "RCPT [\\xc3\\xbc@example.org]",
        ),
        // In a quoted string `>` is an ordinary character, and `\"` does not close the string.
        (
            r#"RCPT TO:<"a>b"@example.org>"#,
            r#"RCPT [\"a>b\"@example.org]"#,
        ),
        (
            r#"RCPT TO:<"a\">b"@example.org> K=v"#,
            r#"RCPT [\"a\\\">b\"@example.org] K=v"#,
        ),
        (
            r#"RCPT TO:<"a\\"@example.org>"#,
            r#"RCPT [\"a\\\\\"@example.org]"#,
        ),
        // Outside a quoted string a backslash means nothing.
        (r"RCPT TO:<a\> K", r"RCPT [a\\] K"),
    ]);
}

#[test]
fn a_path_without_its_exact_syntax_is_malformed() {
    for argument in [
        "FROM",
        "FROM:",
        "FROM:a@example.org",
        "FROM: <a@example.org>",
        "FROM :<a@example.org>",
        " FROM:<a@example.org>",
        "TO:<a@example.org>",
        "FROM:<a@example.org",
        "FROM:<a@example.org>x",
        "FROM:<a@example.org>>",
        "FROM:<<a@example.org>>",
        r#"FROM:<"a@example.org>"#,
        r#"FROM:<"a\"@example.org>"#,
    ] {
        assert_lines(&[(&format!("MAIL {argument}"), "malformed")]);
    }
    assert_lines(&[("RCPT FROM:<a@example.org>", "malformed")]);
}

#[test]
fn a_source_route_is_reported() {
    assert_lines(&[
        (
            "RCPT TO:<@a.example.org,@b.example.org:user@example.org>",
            "RCPT route [@a.example.org,@b.example.org:user@example.org]",
        ),
        (
            "MAIL FROM:<@a:b@example.org>",
            "MAIL route [@a:b@example.org]",
        ),
        (
            r#"MAIL FROM:<"@a:b"@example.org>"#,
            r#"MAIL [\"@a:b\"@example.org]"#,
        ),
    ]);
}

#[test]
fn parameters_come_as_keys_and_values() {
    assert_lines(&[
        (
            "MAIL FROM:<a@example.org> SIZE=1000 body=8BITMIME SMTPUTF8 X-1=!<>~",
            "MAIL [a@example.org] SIZE=1000 body=8BITMIME SMTPUTF8 X-1=!<>~",
        ),
        (
            "RCPT TO:<a@example.org> 1=\u{e9}",
            "RCPT [a@example.org] 1=\\xc3\\xa9",
        ),
    ]);
}

#[test]
fn a_parameter_outside_the_syntax_is_malformed() {
    for parameters in [
        " A=1", "A=1  B=2", "A=", "=1", "-A=1", "A_B=1", "A=1=2", "A=\u{1}", "A=\u{7f}",
        "A=1\tB=2", "\u{e9}=1", "OK A=",
    ] {
        assert_lines(&[(
            &format!("MAIL FROM:<a@example.org> {parameters}"),
            "malformed",
        )]);
    }
}

#[test]
fn a_chunk_is_exactly_as_long_as_announced() {
    for (input, expected) in [
        (
            "BDAT 5\r\nHelloNOOP\r\n",
            &["BDAT 5", "message Hello", "end of chunk", "NOOP"][..],
        ),
        (
            "bdat 7 last\r\nNOOP\r\n.NOOP\r\n",
            &[
                "BDAT 7 LAST",
                r"message NOOP\r\n.",
                "end of last chunk",
                "NOOP",
            ],
        ),
        // A dot means nothing here.
        (
            "BDAT 10 LAST\r\na\r\n.\r\n..\r\nQUIT\r\n",
            &[
                "BDAT 10 LAST",
                r"message a\r\n.\r\n..\r\n",
                "end of last chunk",
                "QUIT",
            ],
        ),
        ("BDAT 0\r\nNOOP\r\n", &["BDAT 0", "end of chunk", "NOOP"]),
        ("BDAT 0 LAST\r\n", &["BDAT 0 LAST", "end of last chunk"]),
        (
            "BDAT 007 \r\n1234567",
            &["BDAT 7", "message 1234567", "end of chunk"],
        ),
    ] {
        assert_eq!(whole(&[input.as_bytes()]), expected, "{input:?}");
    }
}

/// Where such a chunk ends is unknown, so reading on would take message text for commands.
#[test]
fn a_chunk_without_a_valid_size_is_an_error() {
    for argument in [
        "",
        " ",
        " x",
        " -1",
        " +1",
        " 0x10",
        " 1.0",
        " LAST",
        " 5 LAS",
        " 5 LASTX",
        " 5  LAST",
        " 5 LAST x",
        "  5",
        " 5\tLAST",
        // No space after the verb: a laxer reader would still take a chunk here.
        "\t5",
        "5",
        "\t5 LAST",
        "\x005",
        "-5",
        "\t99999999",
        " 99999999999999999999999999x",
        // Valid digits, but more than can be counted.
        " 99999999999999999999999999",
        " 99999999999999999999999999",
    ] {
        let input = format!("BDAT{argument}\r\nQUIT\r\n");
        assert_eq!(
            whole(&[input.as_bytes()]),
            ["error: BadChunkSize"],
            "{argument:?}"
        );
    }
}

/// After `BDAT` every reader must agree on whether a chunk follows, and an honest client sends none of these.
#[test]
fn a_line_that_a_laxer_reader_takes_for_bdat_is_an_error() {
    for line in [
        "BDATA",
        "BDATA 5",
        "bdatz5",
        "BDATALONGVERB 5",
        " BDAT 5",
        "\tBDAT 5",
        "\0BDAT 5",
        " \t\0 bdat 5 LAST",
        " BDAT",
        " BDATA 5",
    ] {
        let input = format!("{line}\r\nNOOP\r\n");
        assert_eq!(
            whole(&[input.as_bytes()]),
            ["error: BadChunkSize"],
            "{line:?}"
        );
    }
}

/// Whatever a reader may strip from the front of a line: all that is not printable ASCII.
#[test]
fn no_leading_byte_that_is_not_printable_hides_bdat() {
    for blank in [
        &b"\x0b"[..],
        b"\x0c",
        b"\x08",
        b"\x1c",
        b"\x1f",
        b"\x7f",
        b"\x85",
        b"\xa0",
        // A no-break space, a byte order mark and a zero-width space in UTF-8, and a telnet command.
        b"\xc2\xa0",
        b"\xef\xbb\xbf",
        b"\xe2\x80\x8b",
        b"\xff\xfb\x01",
        b" \x0b",
    ] {
        let input = [blank, b"BDAT 5\r\nNOOP\r\n"].concat();
        let log = whole(&[&input]);
        assert_eq!(log, ["error: BadChunkSize"], "{}", blank.escape_ascii());
    }
    // Every single byte of the range. CR and LF never reach the parser.
    for blank in (0..=0x20_u8).chain(0x7f..=0xff) {
        if matches!(blank, b'\r' | b'\n') {
            continue;
        }
        let input = [&[blank][..], b"BDAT 5\r\nNOOP\r\n"].concat();
        assert_eq!(whole(&[&input]), ["error: BadChunkSize"], "{blank:#04x}");
    }
}

/// Printable bytes before `BDAT`, the first and the last of them included, and any byte inside it make
/// another verb.
#[test]
fn a_line_without_bdat_as_its_verb_is_only_unknown() {
    for line in [
        "BDA", " BDA", "XBDAT 5", "x BDAT 5", "!BDAT 5", "~BDAT 5", "B\0DAT 5", " NOOP", " ", "\0",
    ] {
        let input = format!("{line}\r\nNOOP\r\n");
        assert_eq!(whole(&[input.as_bytes()]), ["unknown", "NOOP"], "{line:?}");
    }
}
