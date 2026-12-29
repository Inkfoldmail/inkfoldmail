//! Operations 3 and 4.

use super::*;

const OURS: &str = "mx.inkfold.example";

fn name(text: &str) -> Name {
    Name(text.to_owned())
}

/// Results with this text in every place the sender controls.
fn hostile(text: &str) -> Results {
    Results {
        spf: Spf {
            result: SpfResult::Fail,
            domain: name(text),
        },
        dkim: vec![Dkim {
            result: DkimResult::Fail,
            domain: name(text),
            selector: name(text),
        }],
        arc: crate::Arc::None,
        dmarc: Dmarc {
            result: DmarcResult::Fail,
            domain: name(text),
            spf_aligned: false,
            dkim_aligned: false,
            published: Some(Policy::Reject),
            in_effect: Some(Policy::Quarantine),
        },
        header_counts: None,
        used: Used::default(),
    }
}

/// One field: each line but the first is folded, and there is nothing after it.
pub(crate) fn assert_one_field(header: &str) {
    let lines: Vec<&str> = header.strip_suffix("\r\n").unwrap().split("\r\n").collect();
    assert!(lines[0].starts_with("Authentication-Results: "));
    assert!(
        lines[1..]
            .iter()
            .all(|line| line.starts_with('\t') && !line.trim().is_empty())
    );
    assert!(
        header
            .replace("\r\n", "")
            .bytes()
            .all(|b| b == b'\t' || (b' '..=b'~').contains(&b))
    );
    assert!(lines.iter().all(|line| line.len() <= 998));
}

#[test]
fn a_whole_header() {
    let results = check(&bank(), signed().as_bytes());
    let want = "Authentication-Results: mx.inkfold.example;\r\n\
        \tspf=none smtp.mailfrom=bounce.example;\r\n\
        \tdkim=pass header.d=bank.example header.s=s;\r\n\
        \tarc=none;\r\n\
        \tdmarc=pass header.from=bank.example policy.dmarc=reject\r\n";
    assert_eq!(header(&results), want);
}

#[test]
fn an_empty_sender_is_written_as_its_helo_domain() {
    let dns = FakeDns::new([("mx.example", txt("v=spf1 -all"))]);
    let checker = Checker::new(&dns, &dns).unwrap();
    let first = wait(checker.check_envelope(envelope(CLIENT, "mx.example", ""), WIDE));
    let written = header(&wait(checker.start_message(first, NOW).finish()));
    assert!(written.contains("spf=fail smtp.mailfrom=mx.example;"));
}

#[test]
fn a_name_from_the_message_cannot_add_anything() {
    let long = "x".repeat(253);
    for text in [
        "a\r\nX-Evil: yes",
        "a\nX-Evil: yes",
        "a; dkim=pass header.d=bank.example",
        "a (comment",
        "a) dkim=pass",
        "a\"; dkim=pass; x=\"",
        "a\\\"; dkim=pass; x=\"",
        "a\\",
        "b\u{fc}cher.example",
        "\0",
        &long,
    ] {
        let written = header(&hostile(text));
        assert_one_field(&written);
        // Outside of quoted strings there are only our own entries.
        let (mut quoted, mut escaped) = (false, false);
        let mut outside = String::new();
        for character in written.chars() {
            match character {
                _ if escaped => escaped = false,
                '\\' if quoted => escaped = true,
                '"' => quoted = !quoted,
                _ if !quoted => outside.push(character),
                _ => {}
            }
        }
        assert!(!quoted);
        assert_eq!(outside.matches(';').count(), 4, "{text:?}");
        assert!(
            !outside.contains("pass") && !outside.contains('('),
            "{text:?}"
        );
    }
    let mailfrom = |text: &str| header(&hostile(text));
    assert!(mailfrom("a\"b\\c d\u{fc}").contains(r#" smtp.mailfrom="a\"b\\c d?";"#));
    assert!(mailfrom("a_b-c.d").contains(" smtp.mailfrom=a_b-c.d;"));
    assert!(!mailfrom("").contains("smtp.mailfrom"));
    // Long ones start a line. Longer than any name in DNS: left out.
    assert!(mailfrom(&"x".repeat(60)).contains("fail smtp.mailfrom=xx"));
    assert!(mailfrom(&"x".repeat(61)).contains("fail\r\n\tsmtp.mailfrom=xx"));
    assert!(mailfrom(&long).contains("fail\r\n\tsmtp.mailfrom=xx"));
    assert!(!mailfrom(&"x".repeat(254)).contains("xx"));
}

#[test]
fn the_identifier_is_letters_digits_dots_and_dashes() {
    let results = hostile("a.example");
    for bad in [
        "",
        "a b",
        "a\r\nX: y",
        "a;b",
        "a_b",
        "b\u{fc}",
        "a(b)",
        "\"a\"",
    ] {
        assert_eq!(
            write_header(&results, bad, TEXT),
            Err(HeaderRefused::Identifier),
            "{bad:?}"
        );
        assert_eq!(
            find_own_headers(b"", bad, TEXT),
            Err(HeaderRefused::Identifier),
            "{bad:?}"
        );
    }
    assert!(write_header(&results, "Mx-1.example", TEXT).is_ok());
}

#[test]
fn inv_5_a_header_over_its_budget_is_not_written() {
    let results = hostile("a.example");
    let size = header(&results).len();
    let run = |bytes, items| {
        write_header(
            &results,
            OURS,
            TextLimits {
                bytes,
                items,
                depth: 0,
            },
        )
    };
    assert!(run(size, 4).is_ok());
    assert_eq!(run(size - 1, 4), Err(HeaderRefused::Budget));
    assert_eq!(run(size, 3), Err(HeaderRefused::Budget));
}

/// The fields found in this block, as text, and whether each is unreadable.
fn find(block: &str, limits: TextLimits) -> Vec<(&str, bool)> {
    let found = find_own_headers(block.as_bytes(), OURS, limits).unwrap();
    found
        .into_iter()
        .map(|found| (&block[found.range], found.unreadable))
        .collect()
}

#[test]
fn our_identifier_is_found_however_it_is_written() {
    for value in [
        " mx.inkfold.example; dkim=pass",
        " MX.Inkfold.Example; dkim=pass",
        "mx.inkfold.example;dkim=pass",
        "\r\n mx.inkfold.example\r\n ; dkim=pass",
        " (a (nested) \\) comment) mx.inkfold.example 1 (more); none",
        " (a)\r\n\t(b) mx.inkfold.example",
        " \"mx.inkfold.example\"; none",
        " mx.inkfold.example(x); none",
    ] {
        for field in [
            "Authentication-Results",
            "AUTHENTICATION-results",
            "Authentication-Results \t",
        ] {
            let ours = format!("{field}:{value}\r\n");
            let block = format!("From: a@b\r\n{ours}To: c@d\r\n\r\n");
            assert_eq!(find(&block, TEXT), [(ours.as_str(), false)], "{ours:?}");
        }
    }
}

#[test]
fn fields_of_others_are_left_alone() {
    for value in [
        " mx.other.example; dkim=pass",
        " mx.inkfold.example.evil.example; dkim=pass",
        " (mx.inkfold.example) other; none",
        " x.mx.inkfold.example; none",
    ] {
        assert_eq!(
            find(&format!("Authentication-Results:{value}\r\n\r\n"), TEXT),
            []
        );
    }
    let block = "X-Authentication-Results: mx.inkfold.example\r\n\r\n";
    assert_eq!(find(block, TEXT), []);
}

#[test]
fn an_identifier_that_cannot_be_read_is_marked() {
    for value in [
        "",
        " ; none",
        " (open mx.inkfold.example",
        " (open\\",
        " \"open",
        " \"open\\",
        " \"\"; none",
        " \"mx.inkfold(c).example\"; x",
        " \"mx.\\inkfold.example\"; x",
        " \" mx.inkfold.example\"; x",
        " \"mx.inkfold.example \"; x",
        " \"mx.inkfold.\r\n example\"; x",
        " \"mx.inkfold.example\r\n \"; x",
        " \"mx.inkfold.example\0\"; x",
        " \"mx.inkfold.example;\"; x",
        " mx.inkfold.example/x; none",
        " \"mx.inkfold.example\"x; none",
        " ) mx.inkfold.example",
        " \\xmx.inkfold.example",
    ] {
        let block = format!("Authentication-Results:{value}\r\n");
        assert_eq!(find(&block, TEXT), [(block.as_str(), true)], "{value:?}");
    }
}

#[test]
fn a_block_that_is_not_clean_is_an_error() {
    let ours = "Authentication-Results: mx.inkfold.example; dmarc=pass\r\n";
    for block in [
        format!("X: a\n{ours}"),
        format!("X: a\r{ours}"),
        format!("junk\r\n{ours}"),
        format!(" folded\r\n{ours}"),
        format!("\r\n{ours}"),
        ours.trim_end().to_owned(),
    ] {
        let found = find_own_headers(block.as_bytes(), OURS, TEXT);
        assert_eq!(found, Err(HeaderRefused::Block), "{block:?}");
    }
    assert_eq!(find("", TEXT), []);
}

#[test]
fn what_follows_the_identifier_must_be_the_end_a_semicolon_or_a_version() {
    for (value, unreadable) in [
        (" mx(c).inkfold.example; dmarc=pass", true),
        (" mx.inkfold.example (c) x; dmarc=pass", true),
        (" mx.inkfold.example (c; dmarc=pass", true),
        (" other.example dmarc=pass", true),
        (" mx.inkfold.example (c)", false),
        (" mx.inkfold.example (c) ; dmarc=pass", false),
        (" mx.inkfold.example (c) 1; dmarc=pass", true),
        (" mx.inkfold.example 1 junk; x", true),
        (" mx.inkfold.example 1.other; x", true),
        (" mx.inkfold.example 1(c)2; x", true),
        (" mx.inkfold.example 1 (c; x", true),
        (" mx.inkfold.example 1; x", false),
        (" mx.inkfold.example\r\n\t12 (c) ; x", false),
        (" mx.inkfold.example 1", false),
    ] {
        let block = format!("Authentication-Results:{value}\r\n");
        assert_eq!(
            find(&block, TEXT),
            [(block.as_str(), unreadable)],
            "{value:?}"
        );
    }
}

/// Without the comment or the quotes, the digits may complete our name.
#[test]
fn a_digit_of_our_identifier_does_not_pass_for_a_version() {
    for (ours, value) in [
        ("mx1.inkfold.example", "mx(c)1.inkfold.example"),
        ("mx.inkfold2.example", "mx.inkfold(c)2.example"),
        ("mx.inkfold.example1", "mx.inkfold.example(c)1"),
        ("mx.inkfold.example1", "mx.inkfold.example (c) 1"),
        ("mx.inkfold.example1", "\"mx.inkfold.example\"1"),
        ("mx.inkfold.example1", "\"mx.inkfold.example(c)1\""),
        // Nor when a reader drops the space.
        ("mx.inkfold.example1", "mx.inkfold.example 1"),
        ("mx.inkfold.example1", "mx.inkfold.example\r\n 1"),
        ("mx.inkfold.example1", "MX.inkfold.example 1"),
        ("mx.inkfold.example1", "\"mx.inkfold.example\" 1"),
        ("mx.inkfold.example.1", "mx.inkfold.example. 1"),
        ("mx.inkfold.example1", "mx.inkfold.example. 1"),
        ("mx.inkfold.example1", "\"mx.inkfold.example.\" 1"),
        ("mx.inkfold.example1", "mx.inkfold.example.\r\n 1"),
    ] {
        let block = format!("Authentication-Results: {value}; dmarc=pass\r\n");
        let found = find_own_headers(block.as_bytes(), ours, TEXT).unwrap();
        assert_eq!(
            found,
            [Found {
                range: 0..block.len(),
                unreadable: true
            }],
            "{value:?}"
        );
    }
}

#[test]
fn a_final_dot_does_not_hide_our_identifier() {
    let block = "Authentication-Results: mx.inkfold.example.; dmarc=pass\r\n";
    assert_eq!(find(block, TEXT), [(block, false)]);
    // Nor does one in the identifier the caller gives.
    for block in [
        block,
        "Authentication-Results: mx.inkfold.example; dmarc=pass\r\n",
    ] {
        let found = find_own_headers(block.as_bytes(), "mx.inkfold.example.", TEXT).unwrap();
        assert_eq!(found.len(), 1, "{block:?}");
    }
}

/// It may be the U-label form of ours (RFC 8601, 5).
#[test]
fn an_identifier_that_is_not_ascii_is_marked() {
    for value in ["b\u{fc}cher.example", "\"b\u{fc}cher.example\""] {
        let block = format!("Authentication-Results: {value}; dmarc=pass\r\n");
        let found = find_own_headers(block.as_bytes(), "xn--bcher-kva.example", TEXT).unwrap();
        assert_eq!(
            found,
            [Found {
                range: 0..block.len(),
                unreadable: true
            }],
            "{value:?}"
        );
    }
}

#[test]
fn inv_5_the_search_keeps_to_its_budget() {
    let nested = "Authentication-Results: ((x)) other; none\r\n";
    assert_eq!(find(nested, TextLimits { depth: 2, ..TEXT }), []);
    assert_eq!(
        find(nested, TextLimits { depth: 1, ..TEXT }),
        [(nested, true)]
    );
    // A closed comment gives its depth back.
    let beside = "Authentication-Results: (a)(b) other; none\r\n";
    assert_eq!(find(beside, TextLimits { depth: 1, ..TEXT }), []);

    let one = "Authentication-Results: other\r\n";
    let two = one.repeat(2);
    assert_eq!(find(&two, TextLimits { items: 2, ..TEXT }), []);
    assert_eq!(find(&two, TextLimits { items: 1, ..TEXT }), [(one, true)]);
    // One space, five letters and the line end, twice.
    assert_eq!(find(&two, TextLimits { bytes: 16, ..TEXT }), []);
    assert_eq!(find(&two, TextLimits { bytes: 15, ..TEXT }), [(one, true)]);
}

#[test]
fn our_own_header_is_found_again() {
    let written = header(&check(&bank(), signed().as_bytes()));
    assert_eq!(find(&written, TEXT), [(written.as_str(), false)]);
}

#[test]
fn inv_7_debug_output_and_errors_name_nobody() {
    let results = check_from(&bank(), "joe@bounce.example", signed().as_bytes(), WIDE);
    let errors = [
        HeaderRefused::Identifier,
        HeaderRefused::Budget,
        HeaderRefused::Block,
    ]
    .map(|error| error.to_string());
    let others = [SelfTestFailed.to_string(), ResolverUnusable.to_string()];
    assert!(errors.iter().chain(&others).all(|error| !error.is_empty()));
    let text = format!("{results:?} {errors:?} {others:?}");
    for secret in ["bank", "bounce", "joe", "example", CLIENT] {
        assert!(!text.contains(secret), "{secret}");
    }
    assert_eq!(format!("{:?}", results.spf.domain), "Name(..)");
}

/// Issue 39. No name in DNS ends in two dots, but a reader that trims them all finds ours.
#[test]
fn several_final_dots_do_not_hide_our_identifier() {
    for (ours, value, want) in [
        // What the fuzzer found, as its harness writes it.
        ("mx.example", "MX.example..\r\n \r\n ; x", Some(true)),
        ("mx.example", "mx.example..", Some(true)),
        ("mx.example", "mx.example...; x", Some(true)),
        ("mx.example.", "mx.example..; x", Some(true)),
        ("mx.example", "mx.example..\r\n\t; x", Some(true)),
        ("mx.example", "(c) mx.example..(c); x", Some(true)),
        ("mx.example", "\"mx.example..\"; x", Some(true)),
        ("mx.example", "mx.example.. 1; x", Some(true)),
        ("mx.example1", "mx.example.. 1; x", Some(true)),
        ("mx.example1", "\"mx.example...\"\r\n 1; x", Some(true)),
        // Dots that a space or a comment sets apart.
        ("mx.example", "mx.example. .; x", Some(true)),
        ("mx.example", "mx.example.(c).; x", Some(true)),
        ("mx.example", "mx.example\r\n ..; x", Some(true)),
        // One final dot is the name itself.
        ("mx.example", "mx.example.\r\n \r\n ; x", Some(false)),
        ("mx.example", "mx.example. 1; x", Some(false)),
        // Other names.
        ("mx.example", "mx.example..evil.example; x", None),
        ("mx.example", "mx..example; x", None),
        ("mx.example", "mx.other.example..; x", None),
        ("mx.example", "..; x", None),
    ] {
        let block = format!("Authentication-Results:{value}\r\n");
        let found = find_own_headers(block.as_bytes(), ours, TEXT).unwrap();
        let want = want.map(|unreadable| Found {
            range: 0..block.len(),
            unreadable,
        });
        assert_eq!(found, Vec::from_iter(want), "{ours:?} {value:?}");
    }
}
