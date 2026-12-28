//! What the guard reports about a message within the limits.

use crate::messages::{guard, multipart};
use inkfold_mime_guard::{Leaf, Part};

fn part(content_type: Option<&str>, file_name: Option<&str>, bytes: usize) -> Part {
    Part {
        content_type: content_type.map(Into::into),
        file_name: file_name.map(Into::into),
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
    let message = "Content-Type: application/zip\r\nContent-Transfer-Encoding: base64\r\n\r\naaaa";
    let found = guard(message).expect("within the limits");
    assert_eq!(
        found.leaves,
        [Leaf::Content(part(Some("application/zip"), None, 4))]
    );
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
    assert!(!format!("{found:?}").contains("canary"));
}
