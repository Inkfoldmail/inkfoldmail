//! One table for each rule of the grammar, and the limits.

use inkfold_smtp_codec::{Budget, COMMAND_LINE, MailboxError, mailbox};

use crate::reader::{expected, run};

/// Checks what comes out against a literal, and the second reader against the same.
fn takes(path: &[u8], local: &[u8], domain: &[u8]) {
    let shown = path.escape_ascii();
    let halves = Ok((local.to_vec(), domain.to_vec()));
    assert_eq!(run(path), halves, "{shown}");
    assert_eq!(expected(path), halves, "reference: {shown}");
}

fn refuses(path: &[u8], error: MailboxError) {
    let shown = path.escape_ascii();
    assert_eq!(run(path), Err(error), "{shown}");
    assert_eq!(expected(path), Err(error), "reference: {shown}");
}

/// Puts every byte from 0 to 255 between `before` and `after`. Those in `good` are taken.
fn every_byte(before: &str, after: &str, good: impl Fn(u8) -> bool) {
    for byte in 0..=255 {
        let path = [before.as_bytes(), &[byte], after.as_bytes()].concat();
        let shown = path.escape_ascii();
        let result = run(&path);
        let error = match byte {
            0x80.. => Some(MailboxError::NotAscii),
            _ if good(byte) => None,
            _ => Some(MailboxError::Syntax),
        };
        assert_eq!(result.as_ref().err(), error.as_ref(), "{shown}");
        assert_eq!(result, expected(&path), "reference: {shown}");
    }
}

#[test]
fn the_two_halves() {
    takes(b"alice@example.com", b"alice", b"example.com");
    // Nothing is cut off or lowered.
    takes(b"Alice+news@Example.COM", b"Alice+news", b"Example.COM");
    takes(b"\"a b\"@example.com", b"a b", b"example.com");
    takes(b"\"alice\"@example.com", b"alice", b"example.com");
    takes(b"\"al\\ice\"@example.com", b"alice", b"example.com");
    takes(b"\"a@b\"@example.com", b"a@b", b"example.com");
    takes(b"\"a\\\"@b\"@example.com", b"a\"@b", b"example.com");
    takes(b"\"\\\\\"@example.com", b"\\", b"example.com");
    takes(b"\"\"@example.com", b"", b"example.com");
    takes(b"alice@xn--a.example", b"alice", b"xn--a.example");
    takes(b"alice@localhost", b"alice", b"localhost");
}

/// The lookup, not the parser, decides about these.
#[test]
fn odd_dots_and_hyphens_pass() {
    takes(b"a..b@example.com", b"a..b", b"example.com");
    takes(b".a@example.com", b".a", b"example.com");
    takes(b"a.@example.com", b"a.", b"example.com");
    takes(b".@example.com", b".", b"example.com");
    takes(b"alice@-a.example", b"alice", b"-a.example");
    takes(b"alice@a-.example", b"alice", b"a-.example");
    takes(b"alice@-", b"alice", b"-");
}

#[test]
fn a_literal_is_recognised_and_not_read() {
    takes(b"alice@[192.0.2.1]", b"alice", b"[192.0.2.1]");
    takes(b"alice@[IPv6:2001:db8::1]", b"alice", b"[IPv6:2001:db8::1]");
    takes(b"alice@[999.1]", b"alice", b"[999.1]");
    takes(b"\"a\"@[x]", b"a", b"[x]");
}

#[test]
fn what_is_no_address() {
    for path in [
        // The whole.
        "",
        "Postmaster",
        "\"\"",
        "@a:alice@example.com",
        "alice",
        "@",
        "@example.com",
        "alice@",
        "\"alice\"@",
        "a@b@example.com",
        "\"a\"@b@example.com",
        // The local part.
        "alice @example.com",
        " alice@example.com",
        "alice(x)@example.com",
        "al\\ice@example.com",
        "a.\"b\"@example.com",
        "\"a\".b@example.com",
        "\"a\"b@example.com",
        "\"a\"\"b\"@example.com",
        "\"a@example.com",
        "\"a\\\"@example.com",
        "\"",
        "\"\\",
        // The domain.
        "alice@example.com.",
        "alice@.example",
        "alice@.",
        "alice@a..example",
        "alice@exa_mple.com",
        "alice@example.com ",
        // The literal.
        "alice@[]",
        "alice@[",
        "alice@]",
        "alice@[1.2.3.4",
        "alice@1.2.3.4]",
        "alice@[1]x",
        "alice@a.[1]",
        "alice@[1][2]",
    ] {
        refuses(path.as_bytes(), MailboxError::Syntax);
    }
}

/// The sets are written as characters here and as numbers in the second reader.
#[test]
fn every_byte_in_every_place() {
    let label = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'-';
    let printable = |byte: u8| (b' '..=b'~').contains(&byte);
    for (before, after) in [("", "a"), ("a", ""), ("a", "a")] {
        every_byte(before, &format!("{after}@example.com"), |byte| {
            byte.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~.".contains(&byte)
        });
        // A backslash needs a byte behind it that is not the closing quote.
        every_byte(
            &format!("\"{before}"),
            &format!("{after}\"@example.com"),
            |byte| match byte {
                b'"' => false,
                b'\\' => !after.is_empty(),
                _ => printable(byte),
            },
        );
        let inside = !before.is_empty() && !after.is_empty();
        every_byte(&format!("a@x.{before}"), &format!("{after}.x"), |byte| {
            label(byte) || (byte == b'.' && inside)
        });
        every_byte(&format!("a@[{before}"), &format!("{after}]"), |byte| {
            label(byte) || b".:".contains(&byte)
        });
    }
    every_byte("\"\\", "\"@example.com", printable);
    every_byte("a@", "", |byte| byte != b'.' && label(byte));
    every_byte("a@[", "]", |byte| label(byte) || b".:".contains(&byte));
}

#[test]
fn the_earlier_check_gives_the_error() {
    // Too long and not ASCII; not ASCII and no address.
    refuses(&[0xff; COMMAND_LINE + 1], MailboxError::OverBudget);
    refuses(b"alice\xff", MailboxError::NotAscii);
    refuses("\u{e4}lice@example.com".as_bytes(), MailboxError::NotAscii);
    let mut room = [0; COMMAND_LINE];
    let error = mailbox(b"\xff", &mut room, &mut Budget::new(0)).err();
    assert_eq!(error, Some(MailboxError::OverBudget));
}

#[test]
fn a_path_of_a_whole_line() {
    let local = [b'a'; 500];
    let path = [&local[..], b"@example.com"].concat();
    assert_eq!(path.len(), 512);
    takes(&path, &local, b"example.com");
    let quoted = [b"\"", &local[..498], b"\"@example.com"].concat();
    assert_eq!(quoted.len(), 512);
    takes(&quoted, &local[..498], b"example.com");
    let longer = [b"a", &path[..]].concat();
    refuses(&longer, MailboxError::OverBudget);
    // Not for want of budget.
    let mut budget = Budget::new(9_999);
    let error = mailbox(&longer, &mut [0; COMMAND_LINE], &mut budget).err();
    assert_eq!(error, Some(MailboxError::OverBudget));
    assert_eq!(budget.remaining(), 9_999);
}

/// SCR-088 has no limit for a label, and 253 bytes for a domain.
#[test]
fn a_long_label_and_many_labels_pass() {
    let local = [b'a'; 242];
    let many = [&b"a."[..]; 126].concat();
    for domain in [&[b'a'; 64][..], &[b'a'; 253], &[&many[..], b"a"].concat()] {
        takes(&[&local, &b"@"[..], domain].concat(), &local, domain);
    }
}

#[test]
fn the_budget_is_charged_once_for_the_whole_path() {
    let over = Some(MailboxError::OverBudget);
    for (path, result) in [
        (&b"alice@example.com"[..], None),
        (b"\"al\\ice\"@example.com", None),
        (b"alice", Some(MailboxError::Syntax)),
        (b"\xffalice", Some(MailboxError::NotAscii)),
    ] {
        let length = path.len();
        for (bytes, error, left) in [
            (length - 1, over, length - 1),
            (length, result, 0),
            (length + 7, result, 7),
        ] {
            let mut budget = Budget::new(bytes);
            let found = mailbox(path, &mut [0; COMMAND_LINE], &mut budget).err();
            assert_eq!((found, budget.remaining()), (error, left));
        }
    }
}
