//! What the guard reports about a message within the limits.

use crate::messages::{guard, multipart};
use inkfold_mime_guard::{FileName, Leaf, Part};

fn part(content_type: Option<&str>, file_name: Option<&str>, bytes: usize) -> Part {
    Part {
        content_type: content_type.map(Into::into),
        file_name: file_name.map_or(FileName::Absent, |name| FileName::Named(name.into())),
        bytes,
    }
}

#[test]
fn a_plain_message_is_one_part_at_depth_0() {
    let found = guard("Subject: x\r\n\r\nhello").expect("within the limits");
    assert_eq!((found.parts, found.depth), (1, 0));
    assert_eq!(found.leaves, [Leaf::Content(part(None, None, 5))]);
}

#[test]
fn leaves_are_listed_in_order_with_type_name_and_length_as_received() {
    let message = multipart("b")
        + "--b\r\nContent-Type: Text/Plain; charset=utf-8\r\n\r\nhello\r\n"
        + "--b\r\nContent-Type: application/pdf; name=other.pdf\r\n"
        + "Content-Disposition: attachment; filename=\"a b.pdf\"\r\n"
        + "Content-Transfer-Encoding: base64\r\n\r\naGVsbG8=\r\n"
        + "--b\r\nContent-Type: image/png; name=pic.png\r\n\r\n\r\n"
        + "--b--\r\n";
    let found = guard(message).expect("within the limits");
    assert_eq!((found.parts, found.depth), (4, 1));
    assert_eq!(
        found.leaves,
        [
            Leaf::Content(part(Some("text/plain"), None, 5)),
            Leaf::Content(part(Some("application/pdf"), Some("a b.pdf"), 8)),
            Leaf::Content(part(Some("image/png"), Some("pic.png"), 0)),
        ]
    );
}

#[test]
fn an_attached_message_is_opened() {
    let message = "Content-Type: message/rfc822\r\n\r\nSubject: y\r\n\r\nhello";
    let found = guard(message).expect("within the limits");
    assert_eq!((found.parts, found.depth), (2, 1));
    assert_eq!(found.leaves, [Leaf::Content(part(None, None, 5))]);
}

#[test]
fn an_encoded_message_is_not_opened_and_says_so() {
    for kind in ["message/rfc822", "message/global"] {
        for encoding in ["base64", "Quoted-Printable"] {
            let message = format!(
                "Content-Type: {kind}\r\nContent-Transfer-Encoding: {encoding}\r\n\r\nU3ViamVjdDogeQ0KDQpoaQ=="
            );
            let found = guard(message).expect("within the limits");
            assert_eq!((found.parts, found.depth), (1, 0));
            assert_eq!(
                found.leaves,
                [Leaf::EncodedMessage(part(Some(kind), None, 24))]
            );
        }
    }
}

#[test]
fn a_message_in_an_unknown_encoding_is_read_as_it_stands() {
    let message = "Content-Type: message/rfc822\r\nContent-Transfer-Encoding: x-uuencode\r\n\r\n\
        Subject: y\r\n\r\nhi";
    let found = guard(message).expect("within the limits");
    assert_eq!((found.parts, found.depth), (2, 1));
    assert_eq!(found.leaves, [Leaf::Content(part(None, None, 2))]);
}

#[test]
fn an_encoded_message_in_a_digest_needs_no_content_type() {
    // In a digest, a part without a content type is a message (RFC 2046).
    let message = "Content-Type: multipart/digest; boundary=b\r\n\r\n\
        --b\r\nContent-Transfer-Encoding: base64\r\n\r\nU3ViamVjdDogeQ0KDQpoaQ==\r\n\
        --b\r\n\r\nSubject: y\r\n\r\nhi\r\n--b--\r\n";
    let found = guard(message).expect("within the limits");
    assert_eq!(
        found.leaves,
        [
            Leaf::EncodedMessage(part(None, None, 24)),
            Leaf::Content(part(None, None, 2)),
        ]
    );
}

#[test]
fn encoded_content_that_is_no_message_is_content() {
    for kind in ["application/zip", "message/delivery-status", "text/rfc822"] {
        let message =
            format!("Content-Type: {kind}\r\nContent-Transfer-Encoding: base64\r\n\r\naaaa");
        let found = guard(message).expect("within the limits");
        assert_eq!(found.leaves, [Leaf::Content(part(Some(kind), None, 4))]);
    }
}

#[test]
fn a_file_name_that_is_not_text_is_accepted() {
    let message = b"Content-Disposition: attachment; filename=\"\xff\xfe.txt\"\r\n\r\nx";
    let found = guard(message).expect("within the limits");
    assert_eq!(
        found.leaves,
        [Leaf::Content(part(None, Some("\u{fffd}\u{fffd}.txt"), 1))]
    );
}

#[test]
fn inv_7_debug_output_holds_no_message_data() {
    let message = "Content-Type: application/canary-type; name=canary-name\r\n\r\ncanary-body";
    let found = guard(message).expect("within the limits");
    let shown = format!("{found:?}");
    assert!(shown.contains("bytes: 11") && !shown.contains("canary"));
    let name = FileName::Named(b"canary".to_vec());
    assert_eq!(format!("{name:?}"), "Named(..)");
}

#[test]
fn inv_7_a_refusal_names_the_limit_and_nothing_else() {
    let message = format!("X-Canary: {}\r\n\r\n", "canary".repeat(1_000));
    let refusal = guard(message).expect_err("the line is too long");
    assert_eq!(refusal.to_string(), "a header line is too long");
    assert_eq!(format!("{refusal:?}"), "HeaderLineTooLong");
}

/// The one leaf of `message`, which must hold one part.
fn only_leaf(message: impl AsRef<[u8]>) -> Option<Leaf> {
    let mut found = guard(message).ok()?;
    if (found.parts, found.leaves.len()) != (1, 1) {
        return None;
    }
    found.leaves.pop()
}

#[test]
fn a_multipart_whose_boundary_the_library_dropped_is_not_vouched_for() {
    let with = |junk: usize, parts: usize| {
        format!(
            "Content-Type: multipart/mixed{};boundary=b\r\n\r\n{}--b--\r\n",
            ";a=b".repeat(junk),
            "--b\r\n\r\nx\r\n".repeat(parts)
        )
    };
    assert!(matches!(
        only_leaf(with(1_000, 5_000)),
        Some(Leaf::UnopenedMultipart(_))
    ));
    assert_eq!(
        guard(with(999, 3)).map(|found| (found.parts, found.depth)),
        Ok((4, 1))
    );
}

#[test]
fn a_multipart_without_a_usable_boundary_is_not_vouched_for() {
    for boundary in [
        &b""[..],
        b"; boundary=",
        b"; boundary=\"\"",
        b"; boundary=\xff\xfe",
        b"; boundary=unused",
    ] {
        let head = [b"Content-Type: multipart/mixed", boundary].concat();
        let message = [&head[..], b"\r\n\r\n--\xff\xfe\r\n\r\nx"].concat();
        let described = part(Some("multipart/mixed"), None, 9);
        assert_eq!(only_leaf(message), Some(Leaf::UnopenedMultipart(described)));
    }
}

/// The file name the guard reports for a message of one part with `fields` in its header block.
fn file_name(fields: &str) -> Option<FileName> {
    match only_leaf(format!("{fields}\r\n\r\nx"))? {
        Leaf::Content(part) => Some(part.file_name),
        _ => None,
    }
}

#[test]
fn a_file_name_the_library_may_have_dropped_is_undetermined() {
    // Two folded lines of 500 numbered sections each.
    let sections: Vec<String> = (0..1_000).map(|at| format!(";a*{at}=b")).collect();
    let (first, second) = sections.split_at(500);
    let junk = ";a=b".repeat(1_000);
    for fields in [
        format!("Content-Disposition: attachment{junk};filename=evil.exe"),
        format!("Content-Type: application/octet-stream{junk};name=evil.exe"),
        format!(
            "Content-Disposition: attachment{}\r\n {};filename=evil.exe",
            first.concat(),
            second.concat()
        ),
        // A name in one field does not vouch for the other field, or for the rest of the name.
        format!("Content-Disposition: attachment;filename=a.pdf\r\nContent-Type: a/b{junk}"),
        format!("Content-Disposition: attachment;filename*0=a{junk};filename*1=.exe"),
    ] {
        assert_eq!(file_name(&fields), Some(FileName::Undetermined));
    }
}

#[test]
fn a_parameter_with_a_language_uses_the_cap_of_the_library_twice() {
    // 501 parameters and 501 `=`: the two quotes of each make the library store more than one.
    let junk = ";a*=b'c'".repeat(500);
    let fields = format!("Content-Disposition: attachment{junk};filename=evil.exe");
    assert_eq!(file_name(&fields), Some(FileName::Undetermined));
}

#[test]
fn a_file_name_before_the_cap_is_reported() {
    let junk = ";a=b".repeat(900);
    assert_eq!(
        file_name(&format!(
            "Content-Disposition: attachment{junk};filename=a.pdf"
        )),
        Some(FileName::Named(b"a.pdf".to_vec()))
    );
    assert_eq!(
        file_name(&format!("Content-Disposition: attachment{junk}")),
        Some(FileName::Absent)
    );
    // The cap is for each field, and other fields don't count.
    assert_eq!(
        file_name(&format!(
            "Content-Type: a/b{junk}\r\nContent-Disposition: a{junk}"
        )),
        Some(FileName::Absent)
    );
    assert_eq!(
        file_name(&format!("X-Junk: {}", "=".repeat(2_000))),
        Some(FileName::Absent)
    );
}

#[test]
fn a_file_name_right_before_the_cap_is_reported() {
    // 999 `=` in the field, the one of the name included.
    let junk = ";a=b".repeat(998);
    let fields = format!("Content-Disposition: attachment{junk};filename=a.pdf");
    assert_eq!(file_name(&fields), Some(FileName::Named(b"a.pdf".to_vec())));
}

#[test]
fn a_file_name_the_library_does_not_use_is_undetermined() {
    for fields in [
        "Content-Disposition: attachment; filename=evil.exe\r\nContent-Disposition: inline",
        "Content-Type: application/x-msdownload; name=evil.exe\r\nContent-Type: text/plain",
        "Content-Disposition: ; filename=evil.exe",
        "Content-Disposition: filename=evil.exe",
        "Content-Type: ; name=evil.exe",
        "Content-Type: name=evil.exe",
        "Content-Type: ; NAME=evil.exe",
    ] {
        assert_eq!(file_name(fields), Some(FileName::Undetermined), "{fields}");
    }
}

#[test]
fn a_file_name_in_the_last_of_two_fields_is_reported() {
    for fields in [
        "Content-Disposition: inline\r\nContent-Disposition: attachment; filename=evil.exe",
        "Content-Type: text/plain\r\nContent-Type: application/x-msdownload; name=evil.exe",
    ] {
        assert_eq!(
            file_name(fields),
            Some(FileName::Named(b"evil.exe".to_vec()))
        );
    }
}

#[test]
fn an_undetermined_file_name_is_not_a_refusal() {
    let long = "a".repeat(1_025);
    let junk = ";a=b".repeat(1_000 - 300);
    let fields = format!(
        "Content-Disposition: attachment;filename={long}\r\n {junk}{}",
        "=".repeat(300)
    );
    assert_eq!(file_name(&fields), Some(FileName::Undetermined));
}

#[test]
fn the_first_of_several_file_names_is_reported() {
    for (fields, name) in [
        (
            "Content-Disposition: attachment; filename=a.pdf; filename=b.exe",
            "a.pdf",
        ),
        (
            "Content-Disposition: attachment; filename=a.pdf; filename*=utf-8''b.exe",
            "a.pdf",
        ),
        (
            "Content-Type: a/b; name=a.exe\r\nContent-Disposition: attachment; filename=b.pdf",
            "b.pdf",
        ),
        (
            "Content-Type: a/b; name=a.exe\r\nContent-Type: a/b; name=b.pdf",
            "b.pdf",
        ),
    ] {
        assert_eq!(file_name(fields), Some(FileName::Named(name.into())));
    }
}

#[test]
fn damage_to_the_delimiters_is_reported() {
    let damaged = |body: &str| guard(multipart("b") + body).map(|found| found.damaged);
    assert_eq!(damaged("--b\r\n\r\nx\r\n--b--\r\n"), Ok(false));
    for body in [
        // Closed before it opens; never closed; opened in the middle of a line.
        "--b--\r\n",
        "--b\r\n\r\nx\r\n--b\r\n",
        "preamble --b\r\n\r\nx\r\n--b--\r\n",
    ] {
        assert_eq!(damaged(body), Ok(true));
    }
}

#[test]
fn a_repeated_field_that_decides_the_structure_is_reported_as_damage() {
    let inner = "--b\r\n\r\nx\r\n".repeat(600) + "--b--\r\n";
    let hidden = [
        format!(
            "Content-Type: multipart/mixed; boundary=b\r\nContent-Type: text/plain\r\n\r\n{inner}"
        ),
        format!(
            "Content-Type: message/rfc822\r\nContent-Type: text/plain\r\n\r\n{}{inner}",
            multipart("b")
        ),
        "Content-Transfer-Encoding: base64\r\nContent-Transfer-Encoding: 7bit\r\n\r\nx".into(),
    ];
    for message in hidden {
        let found = guard(message).expect("within the limits");
        assert_eq!((found.parts, found.damaged), (1, true));
    }
    let once = "Content-Type: a/b\r\nContent-Transfer-Encoding: 7bit\r\n\r\nx";
    assert_eq!(guard(once).map(|found| found.damaged), Ok(false));
}

#[test]
fn headers_without_an_empty_line_are_a_message_without_a_body() {
    for message in ["Subject: x", "Subject: x\r\n", "Subject: x\r\n\r"] {
        assert_eq!(only_leaf(message), Some(Leaf::Content(part(None, None, 0))));
    }
}

/// These three messages hold more than the limits allow for a reader with the default settings of
/// `mail-parser`: about 5,000 parts at depth 43, 5,000 at depth 42, and 801 parts. The guard reports
/// what a reader with its own settings sees, and that is the rule in the documentation of `check`.
#[test]
fn the_limits_hold_for_a_reader_with_the_settings_of_the_guard() {
    let hidden = crate::messages::nested_messages(40).replace("Subject: x\r\n\r\nhi\r\n", "")
        + &crate::messages::flat(5_000);
    let junk = format!("X-Junk: {}\r\n", "a".repeat(3_990)).repeat(300);
    let digest = "Content-Type: multipart/digest; boundary=d\r\n\r\n";

    let late_type =
        format!("{digest}--d\r\n{junk}Content-Type: text/plain\r\n\r\n{hidden}\r\n--d--\r\n");
    let found = guard(late_type).expect("within the limits");
    assert_eq!((found.parts, found.depth), (2, 1));
    assert!(matches!(&found.leaves[..], [Leaf::Content(part)]
        if part.content_type.as_deref() == Some(b"text/plain")));

    let late_encoding = format!(
        "Content-Type: message/rfc822\r\n{junk}Content-Transfer-Encoding: base64\r\n\r\n{hidden}"
    );
    let found = guard(late_encoding).expect("within the limits");
    assert_eq!((found.parts, found.depth), (1, 0));
    assert!(matches!(&found.leaves[..], [Leaf::EncodedMessage(_)]));

    let addresses = format!(
        "Cc: a\r\n{}",
        format!(" {}\r\n", ",a".repeat(1_000)).repeat(300)
    );
    let texts = "--d\r\nContent-Type: text/plain\r\n\r\nSubject: y\r\n\r\nx\r\n".repeat(400);
    let crowded = format!("{addresses}{digest}{texts}--d--\r\n");
    let found = guard(crowded).expect("within the limits");
    assert_eq!((found.parts, found.depth), (401, 1));
}
