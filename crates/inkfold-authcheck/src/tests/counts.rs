//! The header counts: which fields count, and when the counts are not known.

use super::*;
use proptest::collection::vec;
use proptest::prelude::*;

const NAMES: [&str; 4] = ["Date", "From", "Message-ID", "Subject"];

/// In the order of `NAMES`.
fn counts_with(message: &str, limits: Limits) -> Option<[usize; 4]> {
    let counts = check_with(&bank(), message.as_bytes(), limits).header_counts?;
    Some([counts.date, counts.from, counts.message_id, counts.subject])
}

fn counts(message: &str) -> Option<[usize; 4]> {
    counts_with(message, WIDE)
}

#[test]
fn each_name_is_counted_on_its_own() {
    for (place, name) in NAMES.into_iter().enumerate() {
        for number in 0..3 {
            let mut want = [0; 4];
            want[place] = number;
            for field in [
                format!("{name}: x\r\n"),
                format!("{}: x\r\n", name.to_uppercase()),
                format!("{}: x\r\n", name.to_lowercase()),
                format!("{name} \t: x\r\n"),
                format!("{name}:\r\n x\r\n\ty\r\n"),
                format!("{name}:\r\n"),
            ] {
                let message = format!("X: y\r\n{}\r\nHi.\r\n", field.repeat(number));
                assert_eq!(counts(&message), Some(want), "{message:?}");
            }
        }
    }
}

#[test]
fn what_only_looks_like_a_field_of_the_block_is_not_counted() {
    for name in NAMES {
        for message in [
            format!("X: y\r\n {name}: x\r\n\t{name}: x\r\n\r\nHi.\r\n"),
            format!("X-{name}: x\r\n{name}-X: x\r\n\r\nHi.\r\n"),
            format!("X: y\r\n\r\n{name}: x\r\n\r\n{name}: x\r\n"),
            format!(
                "Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n{name}: x\r\n\r\nHi.\r\n--b--\r\n"
            ),
        ] {
            assert_eq!(counts(&message), Some([0; 4]), "{message:?}");
        }
    }
}

/// The library does not take `From<FF>` for a `From` field. If we did not either, the other `From` would pass.
#[test]
fn a_form_feed_before_the_colon_does_not_hide_a_second_from() {
    let real = "From: Joe <joe@bank.example>\r\n";
    let other = "From\x0c: Eve <eve@evil.example>\r\n";
    assert_eq!(
        check(&bank(), signed().as_bytes()).dmarc.result,
        DmarcResult::Pass
    );
    for both in [format!("{other}{real}"), format!("{real}{other}")] {
        let message = signed().replace(real, &both);
        assert_eq!(counts(&message), Some([0, 2, 0, 1]), "{message:?}");
        let results = check(&bank(), message.as_bytes());
        assert_eq!(results.dmarc.result, DmarcResult::RefusedFrom);
    }
    let alone = "Date\x0c: x\r\nMessage-ID\x0c: x\r\n\r\n";
    assert_eq!(counts(alone), Some([1, 0, 1, 0]));
}

#[test]
fn a_block_without_a_field_has_none_of_each() {
    assert_eq!(counts(""), Some([0; 4]));
    assert_eq!(counts("\r\n"), Some([0; 4]));
}

#[test]
fn a_block_without_its_empty_line_is_counted() {
    assert_eq!(counts("Date: x\r\nFrom: y\r\n"), Some([1, 1, 0, 0]));
}

#[test]
fn a_block_that_is_not_clean_has_no_counts() {
    for message in [
        PLAIN.replace("hello", "hel\nlo"),
        PLAIN.replace("hello", "hel\rlo"),
        PLAIN.replace("\r\n", "\n"),
        format!(" folded\r\n{PLAIN}"),
        format!("junk\r\n{PLAIN}"),
        format!("\r\n{PLAIN}"),
        "\r\n\r\nHi.\r\n".to_owned(),
        // The last line has no line end.
        "From: x\r\nSubject: hello".to_owned(),
    ] {
        assert_eq!(counts(&message), None, "{message:?}");
    }
}

#[test]
fn a_later_stop_leaves_the_counts() {
    let message = format!("Date: x\r\n{}", signed());
    let want = Some([1, 1, 0, 1]);
    let dns = |delay| FakeDns { delay, ..bank() };
    for (dns, limits, stop) in [
        (dns(0), Limits { queries: 0, ..WIDE }, Stop::Queries),
        (
            dns(10),
            Limits {
                total_time: Duration::ZERO,
                ..WIDE
            },
            Stop::Time,
        ),
        (
            dns(0),
            Limits {
                signatures: 0,
                ..WIDE
            },
            Stop::Signatures,
        ),
        (
            dns(0),
            Limits {
                from_bytes: 10,
                ..WIDE
            },
            Stop::FromBytes,
        ),
    ] {
        let results = check_with(&dns, message.as_bytes(), limits);
        assert_eq!(results.dmarc.result, DmarcResult::Stopped(stop));
        let counts = results.header_counts;
        assert_eq!(
            counts.map(|c| [c.date, c.from, c.message_id, c.subject]),
            want,
            "{stop:?}"
        );
    }
}

#[test]
fn inv_5_a_block_above_the_limit_has_no_counts() {
    let size = PLAIN.find("\r\n\r\n").unwrap() + 4;
    let dns = bank();
    let checker = Checker::new(&dns, &dns).unwrap();
    for piece in [PLAIN.len(), 1] {
        for (header_bytes, known) in [(size, true), (size - 1, false)] {
            let limits = Limits {
                header_bytes,
                ..WIDE
            };
            let first = wait(checker.check_envelope(envelope(CLIENT, "x", ""), limits));
            let mut check = checker.start_message(first, NOW);
            PLAIN
                .as_bytes()
                .chunks(piece)
                .for_each(|piece| check.write(piece));
            let counts = wait(check.finish()).header_counts;
            let want = HeaderCounts {
                date: 0,
                from: 1,
                message_id: 0,
                subject: 1,
            };
            assert_eq!(counts, known.then_some(want), "{piece} {header_bytes}");
        }
    }
}

#[test]
fn inv_7_no_value_of_a_counted_field_is_shown() {
    let message = "Date: marked\r\nFrom: marked <marked@marked.example>\r\n\
        Message-ID: <marked@marked.example>\r\nSubject: marked\r\n\r\nmarked\r\n";
    let results = check(&bank(), message.as_bytes());
    assert!(results.dmarc.domain.as_str().contains("marked"));
    let shown = format!("{results:?}");
    assert!(shown.contains("message_id: 1"), "{shown}");
    assert!(!shown.to_lowercase().contains("marked"), "{shown}");
}

/// A name, whether each letter is in upper case, what stands before the colon, and the value.
type Written = (usize, Vec<bool>, String, String);

fn field() -> impl Strategy<Value = Written> {
    let value = "( |[!-~]|\r\n [!-~]|\r\n\tFrom: x){0,8}";
    (0usize..8, vec(any::<bool>(), 12), "[ \t]{0,3}", value)
}

proptest! {
    #[test]
    fn a_written_list_of_fields_gives_its_own_counts(list in vec(field(), 0..12), signs in any::<bool>()) {
        let names = [NAMES.as_slice(), &["X-Date", "Fro", "Message-IDs", "Resent-Subject"]].concat();
        let mut want = [0; 4];
        // So that there is a field: a message that starts with an empty line is not clean.
        let mut message = "X: y\r\n".to_owned();
        for (name, upper, blanks, value) in list {
            if let Some(count) = want.get_mut(name) {
                *count += 1;
            }
            for (letter, upper) in names[name].chars().zip(upper) {
                message.push(if upper { letter.to_ascii_uppercase() } else { letter.to_ascii_lowercase() });
            }
            message.extend([blanks.as_str(), ":", &value, "\r\n"]);
        }
        if signs {
            // One `From` and one `Subject` more, and a signature that can pass.
            message += &signed();
            want[1] += 1;
            want[3] += 1;
        } else {
            message += "\r\nFrom: in the body\r\n";
        }
        prop_assert_eq!(counts(&message), Some(want));
        let dmarc = check(&bank(), message.as_bytes()).dmarc.result;
        prop_assert!(want[1] == 1 || dmarc == DmarcResult::RefusedFrom);
    }
}
