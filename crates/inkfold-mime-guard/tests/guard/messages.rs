//! Builders for test messages. Everything they produce is data.

use inkfold_mime_guard::{Budget, Limits, Refusal, Structure, check};

/// Checks `message` with the numbers of spec B5.1 and a budget made for them.
pub fn guard(message: impl AsRef<[u8]>) -> Result<Structure, Refusal> {
    let limits = Limits::default();
    check(message.as_ref(), &limits, &mut Budget::for_limits(&limits))
}

/// `message/rfc822` parts, each inside the one before, with a plain message in the innermost.
pub fn nested_messages(levels: usize) -> String {
    "Content-Type: message/rfc822\r\n\r\n".repeat(levels) + "Subject: x\r\n\r\nhi\r\n"
}

/// Multiparts, each inside the one before and each with its own boundary.
pub fn nested_multiparts(levels: usize) -> String {
    let open = |level| {
        multipart(&format!("b{level}x"))
            + &format!(
                "--b{level}x
"
            )
    };
    let close = |level| {
        format!(
            "--b{level}x--
"
        )
    };
    let opened: String = (0..levels).map(open).collect();
    let closed: String = (0..levels).rev().map(close).collect();
    opened
        + "
hi
" + &closed
}

/// One multipart with `children` parts in it, which makes `children + 1` parts.
pub fn flat(children: usize) -> String {
    multipart("b") + &"--b\r\n\r\nx\r\n".repeat(children) + "--b--\r\n"
}

/// The header block of a multipart.
pub fn multipart(boundary: &str) -> String {
    format!("Content-Type: multipart/mixed; boundary={boundary}\r\n\r\n")
}

/// `block` as the header block of a part that sits inside a multipart.
pub fn in_a_part(block: &str) -> String {
    multipart("b") + "--b\r\n" + block + "\r\nx\r\n--b--\r\n"
}

/// `block` as the header block of a message inside the message.
pub fn in_a_nested_message(block: &str) -> String {
    format!("Content-Type: message/rfc822\r\n\r\n{block}\r\nx\r\n")
}

/// A header line of `bytes` bytes, its line ending not counted.
pub fn line(bytes: usize) -> String {
    format!("X-Long: {}\r\n", "a".repeat(bytes - "X-Long: ".len()))
}

/// `count` header fields.
pub fn fields(count: usize) -> String {
    "X-Field: a\r\n".repeat(count)
}
