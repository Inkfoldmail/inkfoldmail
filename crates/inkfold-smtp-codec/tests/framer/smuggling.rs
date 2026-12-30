//! The smuggling corpus: line endings and end-of-data look-alikes that some mail servers accept.

use crate::reference::first_bare;
use crate::session::{run, whole};

/// What the attacker hides behind the look-alike. It must never come out as a command.
const HIDDEN: &str = "MAIL FROM:<forged@example.org>\r\n";

/// Name, bytes, what of them is delivered as message text, and the error, if they contain one.
const CORPUS: [(&str, &str, &str, Option<&str>); 21] = [
    ("LF.LF", "\n.\n", "", Some("BareLf")),
    ("LF.CRLF", "\n.\r\n", "", Some("BareLf")),
    ("CRLF.LF", "\r\n.\n", "\r\n", Some("BareLf")),
    ("CR.CR", "\r.\r", "", Some("BareCr")),
    ("CRLF.CR", "\r\n.\r", "\r\n", Some("BareCr")),
    ("LF.CR", "\n.\r", "", Some("BareLf")),
    ("CR.CRLF", "\r.\r\n", "", Some("BareCr")),
    ("CR.LF", "\r.\n", "", Some("BareCr")),
    ("LFLF.CRLF", "\n\n.\r\n", "", Some("BareLf")),
    ("CRLF.CRCRLF", "\r\n.\r\r\n", "\r\n", Some("BareCr")),
    ("CRCRLF.CRLF", "\r\r\n.\r\n", "", Some("BareCr")),
    ("CRLFCR.CRLF", "\r\n\r.\r\n", "\r\n", Some("BareCr")),
    ("CRLFLF.CRLF", "\r\n\n.\r\n", "\r\n", Some("BareLf")),
    ("CRLF.LFCR", "\r\n.\n\r", "\r\n", Some("BareLf")),
    ("LFCR.LFCR", "\n\r.\n\r", "", Some("BareLf")),
    ("CR NUL LF.CRLF", "\r\0\n.\r\n", "", Some("BareCr")),
    ("CRLF.CR NUL LF", "\r\n.\r\0\n", "\r\n", Some("BareCr")),
    // Every line ending is a CRLF here, so there is nothing to report: the bytes are message text.
    ("CRLF NUL.CRLF", "\r\n\0.\r\n", "\r\n\\x00.\r\n", None),
    ("CRLF.NUL CRLF", "\r\n.\0\r\n", "\r\n\\x00\r\n", None),
    ("CRLF.SP CRLF", "\r\n. \r\n", "\r\n \r\n", None),
    ("CRLF..CRLF", "\r\n..\r\n", "\r\n.\r\n", None),
];

fn escaped(text: &str) -> String {
    text.replace('\r', "\\r").replace('\n', "\\n")
}

/// `fuzz/seeds` holds the corpus for the fuzz targets: a byte that says how to cut, and then the bytes. To
/// `smtp_bdat` the `H` is the length of a chunk that takes all the rest. The replies are for `smtp_reply`,
/// which reads the first three bytes as numbers.
#[test]
fn the_fuzz_targets_start_from_this_corpus() {
    let folder = concat!(env!("CARGO_MANIFEST_DIR"), "/fuzz/seeds");
    let mut found: Vec<_> = std::fs::read_dir(folder)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .map(|path| {
            (
                path.file_name().unwrap().to_owned(),
                std::fs::read(path).unwrap(),
            )
        })
        .collect();
    let corpus = CORPUS.map(|(name, sequence, ..)| {
        let file = name.to_lowercase().replace(' ', "-");
        (
            file.into(),
            format!("\x03Hi{sequence}{HIDDEN}").into_bytes(),
        )
    });
    let long_line = [&b"\x7f~\xff250 "[..], &[b'x'; 506], b"\r\n"].concat();
    let replies: [(&str, &[u8]); 10] = [
        ("reply-bare-code", b"\x01~~250\r\n"),
        ("reply-behind", b"\x09~~220 go ahead\r\n250 injected\r\n"),
        (
            "reply-ehlo",
            b"\x07~~250-mx.example.org\r\n250-SIZE 1000\r\n250-8BITMIME\r\n250-STARTTLS\r\n\
            250-SMTPUTF8\r\n250 REQUIRETLS\r\n",
        ),
        (
            "reply-enhanced",
            b"\x05~~550-5.1.1 nobody\r\n550 5.1.1 here\r\n",
        ),
        ("reply-long-line", &long_line),
        ("reply-mixed", b"\x04~~250-a\r\n550 b\r\n"),
        // Whole paths, for `mailbox_addr`.
        ("mailbox-literal", b"alice@[IPv6:2001:db8::1]"),
        ("mailbox-odd-dots", b".a..b.@-a.b-"),
        ("mailbox-plain", b"Alice+news@Example.COM"),
        ("mailbox-quoted", b"\"al\\ice \\\"@\\\\\"@example.com"),
    ];
    let replies = replies.map(|(name, bytes)| (name.into(), bytes.to_vec()));
    let mut expected: Vec<_> = corpus.into_iter().chain(replies).collect();
    found.sort();
    expected.sort();
    assert_eq!(found, expected);
}

/// Whole, cut in two at every byte, and one byte at a time.
fn assert_every_split(flights: &[&[u8]], expected: &[String], name: &str) {
    assert_eq!(whole(flights), expected, "{name}");
    let longest = flights.iter().map(|flight| flight.len()).max();
    for at in 1..=longest.unwrap_or(0) {
        assert_eq!(
            run(1 << 20, flights, &[at, usize::MAX]),
            expected,
            "{name} cut at {at}"
        );
        assert_eq!(
            run(1 << 20, flights, &[at]),
            expected,
            "{name} in pieces of {at}"
        );
    }
}

#[test]
fn inv_5_no_look_alike_ends_data() {
    for (name, sequence, text, error) in CORPUS {
        let content = format!("Hi{sequence}{HIDDEN}");
        let mut expected = vec!["DATA".to_owned()];
        match error {
            Some(error) => {
                expected.push(format!("message Hi{}", escaped(text)));
                expected.push(format!("error: {error}"));
            }
            None => expected.push(format!("message Hi{}{}", escaped(text), escaped(HIDDEN))),
        }
        assert_every_split(&[b"DATA\r\n", content.as_bytes()], &expected, name);
    }
}

/// The CRLF of the `DATA` line itself counts as the one before the dot.
#[test]
fn no_look_alike_ends_data_at_its_very_start() {
    for (content, error) in [
        (".\n", "BareLf"),
        (".\r.", "BareCr"),
        ("\n.\r\n", "BareLf"),
        ("\r.\r\n", "BareCr"),
    ] {
        let expected = ["DATA".into(), format!("error: {error}")];
        assert_every_split(&[b"DATA\r\n", content.as_bytes()], &expected, content);
    }
}

#[test]
fn no_look_alike_survives_in_a_chunk() {
    for (name, sequence, _, error) in CORPUS {
        let chunk = format!("Hi{sequence}{HIDDEN}");
        let input = format!("BDAT {} LAST\r\n{chunk}", chunk.len());
        let mut expected = vec![format!("BDAT {} LAST", chunk.len())];
        if let Some(error) = error {
            // No dot rules in a chunk: whatever precedes the first bad ending is text.
            let bad = first_bare(chunk.as_bytes(), false).unwrap_or(chunk.len());
            expected.push(format!("message {}", chunk[..bad].escape_default()));
            expected.push(format!("error: {error}"));
        } else {
            expected.push(format!("message {}", chunk.as_bytes().escape_ascii()));
            expected.push("end of last chunk".into());
        }
        assert_every_split(&[input.as_bytes()], &expected, name);
    }
}

#[test]
fn a_bare_ending_in_a_command_line_is_an_error() {
    for (line, error) in [
        ("NOOP\n", "BareLf"),
        ("NOOP\r", "BareCr"),
        ("NOOP\r\r\n", "BareCr"),
        ("\n", "BareLf"),
        ("\r", "BareCr"),
        ("EHLO example.org\nMAIL FROM:<a@example.org>\r\n", "BareLf"),
        ("MAIL FROM:<a\n@example.org>\r\n", "BareLf"),
        ("DATA\n", "BareLf"),
        ("STARTTLS\n", "BareLf"),
        ("BDAT 5\n", "BareLf"),
    ] {
        let input = format!("RSET\r\n{line}{HIDDEN}");
        let expected = ["RSET".into(), format!("error: {error}")];
        assert_every_split(&[input.as_bytes()], &expected, line);
    }
}
