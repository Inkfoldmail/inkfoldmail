//! Each limit of spec B5.1, just below it and just above it. The numbers are written out here, so that
//! a changed default fails.

use crate::messages::{
    fields, flat, guard, in_a_nested_message, in_a_part, line, multipart, nested_messages,
    nested_multiparts,
};
use inkfold_mime_guard::{Amounts, Budget, Limits, Refusal, Resource, check};

#[test]
fn inv_5_message_length_is_bounded() {
    let mut message = b"Subject: x\r\n\r\n".to_vec();
    message.resize(52_428_800, b'a');
    assert!(guard(&message).is_ok());
    message.push(b'a');
    assert_eq!(guard(&message), Err(Refusal::MessageTooLong));
}

#[test]
fn inv_5_header_line_is_bounded_in_every_block() {
    for block in [
        |b: &str| format!("{b}\r\nx"),
        in_a_part,
        in_a_nested_message,
    ] {
        assert!(guard(block(&line(4_096))).is_ok());
        assert_eq!(guard(block(&line(4_097))), Err(Refusal::HeaderLineTooLong));
    }
}

#[test]
fn a_header_line_is_measured_without_its_line_ending() {
    for ending in ["\n", "\r\n"] {
        let of = |bytes: usize| format!("X: {}{ending}{ending}", "a".repeat(bytes - 3));
        assert!(guard(of(4_096)).is_ok());
        assert_eq!(guard(of(4_097)), Err(Refusal::HeaderLineTooLong));
    }
}

#[test]
fn inv_5_header_fields_are_bounded_in_every_block() {
    for block in [
        |b: &str| format!("{b}\r\nx"),
        in_a_part,
        in_a_nested_message,
    ] {
        assert!(guard(block(&fields(1_000))).is_ok());
        assert_eq!(
            guard(block(&fields(1_001))),
            Err(Refusal::TooManyHeaderFields)
        );
    }
}

#[test]
fn a_folded_field_counts_once() {
    let folded = "X-Field: a\r\n b\r\n\tc\r\n";
    assert!(guard(folded.repeat(1_000) + "\r\n").is_ok());
    assert_eq!(
        guard(folded.repeat(1_001) + "\r\n"),
        Err(Refusal::TooManyHeaderFields)
    );
}

#[test]
fn inv_5_folding_does_not_make_a_header_block_endless() {
    // 1,000 lines of 4,098 bytes is the most that 1,000 fields on a line each can take.
    let folded =
        |lines: usize| line(4_096) + &format!(" {}\r\n", "a".repeat(4_095)).repeat(lines - 1);
    for block in [
        |b: &str| format!("{b}\r\nx"),
        in_a_part,
        in_a_nested_message,
    ] {
        assert!(guard(block(&folded(999))).is_ok());
        assert_eq!(guard(block(&folded(1_001))), Err(Refusal::HeadersTooLarge));
    }
}

#[test]
fn a_header_block_with_every_limit_reached_is_accepted() {
    let full = line(4_096).repeat(1_000);
    for block in [
        |b: &str| format!("{b}\r\nx"),
        in_a_part,
        in_a_nested_message,
    ] {
        assert!(guard(block(&full)).is_ok());
    }
}

#[test]
fn inv_5_depth_is_bounded() {
    for nested in [nested_messages, nested_multiparts] {
        let deepest = guard(nested(10)).expect("10 levels are within the limit");
        assert_eq!((deepest.depth, deepest.parts), (10, 11));
        assert_eq!(guard(nested(11)), Err(Refusal::TooDeep));
    }
}

#[test]
fn inv_5_depth_counts_messages_and_multiparts_together() {
    let mixed = |multiparts| {
        "Content-Type: message/rfc822\r\n\r\n".repeat(5) + &nested_multiparts(multiparts)
    };
    assert_eq!(guard(mixed(5)).map(|found| found.depth), Ok(10));
    assert_eq!(guard(mixed(6)), Err(Refusal::TooDeep));
}

#[test]
fn inv_5_parts_are_bounded() {
    assert_eq!(guard(flat(499)).map(|found| found.parts), Ok(500));
    assert_eq!(guard(flat(500)), Err(Refusal::TooManyParts));
}

#[test]
fn inv_5_parts_are_counted_at_every_level_together() {
    // The root, two multiparts, and `each` parts in both.
    let two = |each: usize| {
        let inner = |name: &str| {
            format!("--b\r\n{}", multipart(name))
                + &format!("--{name}\r\n\r\nx\r\n").repeat(each)
                + &format!("--{name}--\r\n")
        };
        multipart("b") + &inner("one") + &inner("two") + "--b--\r\n"
    };
    assert_eq!(guard(two(248)).map(|found| found.parts), Ok(499));
    assert_eq!(guard(two(249)), Err(Refusal::TooManyParts));
}

#[test]
fn a_message_beyond_two_limits_is_refused_for_one_of_them() {
    let deep = nested_multiparts(11);
    // Exactly 500 parts, so the library stops at neither limit's own count but flags the depth.
    let message =
        multipart("b") + &"--b\r\n\r\nx\r\n".repeat(488) + "--b\r\n" + &deep + "--b--\r\n";
    assert_eq!(guard(message), Err(Refusal::TooDeep));
}

#[test]
fn inv_5_names_are_bounded() {
    let file = |bytes: usize| {
        format!(
            "Content-Type: text/plain\r\nContent-Disposition: attachment; filename=\"{}\"\r\n\r\nx",
            "a".repeat(bytes)
        )
    };
    let kind = |bytes: usize| format!("Content-Type: text/{}\r\n\r\nx", "a".repeat(bytes - 5));
    for named in [&file as &dyn Fn(usize) -> String, &kind] {
        assert!(guard(named(1_024)).is_ok());
        assert_eq!(guard(named(1_025)), Err(Refusal::NameTooLong));
    }
}

#[test]
fn inv_5_every_counter_of_the_budget_fails_closed() {
    let message = nested_multiparts(3);
    let limits = Limits::default();
    let mut enough = Budget::for_limits(&limits);
    check(message.as_bytes(), &limits, &mut enough).expect("within the limits");
    let used = enough.used();
    assert!(check(message.as_bytes(), &limits, &mut Budget::new(used)).is_ok());

    let short = [
        (
            Resource::Bytes,
            Amounts {
                bytes: used.bytes - 1,
                ..used
            },
        ),
        (
            Resource::Items,
            Amounts {
                items: used.items - 1,
                ..used
            },
        ),
        (
            Resource::Depth,
            Amounts {
                depth: used.depth - 1,
                ..used
            },
        ),
        (
            Resource::Steps,
            Amounts {
                steps: used.steps - 1,
                ..used
            },
        ),
    ];
    for (resource, given) in short {
        assert_eq!(
            check(message.as_bytes(), &limits, &mut Budget::new(given)),
            Err(Refusal::BudgetSpent(resource))
        );
    }
}

#[test]
fn the_caller_sets_the_limits() {
    let limits = Limits {
        depth: 1,
        parts: 3,
        ..Limits::default()
    };
    let with = |message: String| {
        check(
            message.as_bytes(),
            &limits,
            &mut Budget::for_limits(&limits),
        )
        .map(|found| found.parts)
    };
    assert_eq!(with(flat(2)), Ok(3));
    assert_eq!(with(flat(3)), Err(Refusal::TooManyParts));
    assert_eq!(with(nested_multiparts(2)), Err(Refusal::TooDeep));
}
