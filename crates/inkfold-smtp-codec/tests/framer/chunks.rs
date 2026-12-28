//! How the bytes were cut on their way never changes what the framer says.

use proptest::collection::vec;
use proptest::prelude::*;

use crate::session::{run, whole};

/// Pieces that reach every state often. Plain random bytes would hardly ever form a CRLF.
fn token() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        8 => prop::sample::select(vec![
            "\r\n", "\r\n", "\r\n.\r\n", ".", "..", "\r", "\n", "a", "\0", " ", "text\r\n",
            "EHLO example.org\r\n", "MAIL FROM:<a@example.org> SIZE=9\r\n",
            "RCPT TO:<@a:b@example.org>\r\n", "BDAT 3\r\n", "BDAT 5 LAST\r\n", "BDAT 0\r\n",
            "BDAT 1\r\n\r", "BDAT 1\r\n\n", "BDAT x\r\n", "RSET\r\n", "NOOP\r\n",
        ])
        .prop_map(|text| text.as_bytes().to_vec()),
        1 => vec(any::<u8>(), 0..9),
        1 => (500_usize..520).prop_map(|length| vec![b'x'; length]),
    ]
}

/// A flight that may open DATA or STARTTLS, which only works at its end.
fn flight() -> impl Strategy<Value = Vec<u8>> {
    let gate = prop::sample::select(vec!["", "", "DATA\r\n", "STARTTLS\r\n", "DATA\r\nearly"]);
    (vec(token(), 0..6), gate).prop_map(|(tokens, gate)| {
        let mut bytes = tokens.concat();
        bytes.extend_from_slice(gate.as_bytes());
        bytes
    })
}

/// What DATA must deliver, worked out from the complete input by splitting it at every CRLF.
fn expected_data(raw: &[u8]) -> Vec<String> {
    let mut log = vec!["DATA".to_owned()];
    let mut text = Vec::new();
    let mut rest = raw;
    let mut verdict = None;
    while verdict.is_none() {
        let end = rest.windows(2).position(|pair| pair == b"\r\n");
        let line = &rest[..end.unwrap_or(rest.len())];
        // A CR that is the very last byte may still become a CRLF.
        let bare = (0..line.len()).find(|&at| {
            line[at] == b'\n' || line[at] == b'\r' && (end.is_some() || at + 1 < line.len())
        });
        let shown = &line[..bare.unwrap_or(line.len())];
        let shown = shown.strip_prefix(b".").unwrap_or(shown);
        match (bare, end) {
            (Some(at), _) => {
                text.extend_from_slice(shown);
                let error = if line[at] == b'\n' {
                    "BareLf"
                } else {
                    "BareCr"
                };
                verdict = Some(format!("error: {error}"));
            }
            (None, Some(_)) if line == b"." => verdict = Some("end of data".into()),
            (None, Some(end)) => {
                text.extend_from_slice(shown);
                text.extend_from_slice(b"\r\n");
                rest = &rest[end + 2..];
            }
            (None, None) => {
                text.extend_from_slice(shown.strip_suffix(b"\r").unwrap_or(shown));
                break;
            }
        }
    }
    if !text.is_empty() {
        log.push(format!("message {}", text.escape_ascii()));
    }
    log.extend(verdict);
    log
}

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::with_cases(2_000) })]

    #[test]
    fn any_cut_gives_the_same_events(
        flights in vec(flight(), 1..6),
        sizes in vec(1_usize..40, 1..8),
        budget in 0_usize..64,
    ) {
        let flights: Vec<&[u8]> = flights.iter().map(Vec::as_slice).collect();
        prop_assert_eq!(run(budget, &flights, &sizes), run(budget, &flights, &[]));
        prop_assert_eq!(run(budget, &flights, &[1]), run(budget, &flights, &[]));
    }

    #[test]
    fn data_is_split_at_crlf_and_nowhere_else(
        raw in vec(prop::sample::select(b"\r\r\r\n\n\n...a\0".to_vec()), 0..24),
    ) {
        // Whatever follows the end of data is a command again, so stop there.
        let expected = expected_data(&raw);
        let mut actual = whole(&[b"DATA\r\n", &raw]);
        actual.truncate(expected.len());
        prop_assert_eq!(actual, expected);
    }

    /// Dot-stuffed by the client and framed here, any text comes out as it went in.
    #[test]
    fn stuffed_text_comes_back(lines in vec("[.a ]{0,4}", 0..8), sizes in vec(1_usize..9, 1..4)) {
        let mut text = String::new();
        let mut stuffed = String::new();
        for line in &lines {
            let dot = if line.starts_with('.') { "." } else { "" };
            text.extend([line, "\r\n"]);
            stuffed.extend([dot, line, "\r\n"]);
        }
        let input = format!("{stuffed}.\r\nNOOP\r\n");
        let mut expected = vec!["DATA".to_owned()];
        if !text.is_empty() {
            expected.push(format!("message {}", text.as_bytes().escape_ascii()));
        }
        expected.extend(["end of data".into(), "NOOP".into()]);
        prop_assert_eq!(run(1 << 20, &[b"DATA\r\n", input.as_bytes()], &sizes), expected);
    }
}
