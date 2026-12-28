//! The hostile messages that card T09 names. Each is refused with its own reason, and none overflows
//! the stack.

use crate::messages::{
    fields, flat, guard, in_a_part, line, multipart, nested_messages, nested_multiparts,
};
use inkfold_mime_guard::{Refusal, Structure};

/// Checks `message` on a stack of 128 KiB, where recursion over its parts would crash the test.
/// `None` if the guard panicked.
fn guard_on_a_small_stack(message: String) -> Option<Result<Structure, Refusal>> {
    let thread = std::thread::Builder::new().stack_size(128 * 1_024);
    thread.spawn(move || guard(message)).ok()?.join().ok()
}

#[test]
fn inv_5_messages_nested_too_deep_are_refused() {
    for levels in [11, 10_000] {
        assert_eq!(
            guard_on_a_small_stack(nested_messages(levels)),
            Some(Err(Refusal::TooDeep))
        );
    }
}

#[test]
fn inv_5_multiparts_nested_too_deep_are_refused() {
    for levels in [11, 10_000] {
        assert_eq!(
            guard_on_a_small_stack(nested_multiparts(levels)),
            Some(Err(Refusal::TooDeep))
        );
    }
}

#[test]
fn inv_5_too_many_parts_are_refused() {
    for parts in [501, 100_000] {
        assert_eq!(
            guard_on_a_small_stack(flat(parts - 1)),
            Some(Err(Refusal::TooManyParts))
        );
    }
}

#[test]
fn a_part_that_reuses_the_boundary_of_its_parent_is_refused() {
    let message =
        multipart("b") + "--b\r\n" + &multipart("b") + "--b\r\n\r\nhi\r\n--b--\r\n--b--\r\n";
    assert_eq!(guard(message), Err(Refusal::BoundaryReused));
}

#[test]
fn a_part_that_reuses_the_boundary_of_an_ancestor_is_refused() {
    let innermost = multipart("b") + "--b\r\n\r\nhi\r\n--b--\r\n";
    let through_a_multipart = multipart("b")
        + "--b\r\n"
        + &multipart("c")
        + "--c\r\n"
        + &innermost
        + "--c--\r\n--b--\r\n";
    let through_a_message =
        multipart("b") + "--b\r\nContent-Type: message/rfc822\r\n\r\n" + &innermost + "--b--\r\n";
    assert_eq!(guard(through_a_multipart), Err(Refusal::BoundaryReused));
    assert_eq!(guard(through_a_message), Err(Refusal::BoundaryReused));
}

#[test]
fn a_part_that_reuses_a_boundary_but_has_no_parts_is_refused() {
    // No delimiter is left for the inner multipart, so the library reads it as text.
    let message = multipart("b") + "--b\r\n" + &multipart("b") + "hi\r\n";
    assert_eq!(guard(message), Err(Refusal::BoundaryReused));
}

#[test]
fn siblings_may_share_a_boundary_and_one_may_be_the_start_of_another() {
    let inner = |name: &str| {
        format!(
            "--b\r\n{}--{name}\r\n\r\nhi\r\n--{name}--\r\n",
            multipart(name)
        )
    };
    let message = multipart("b") + &inner("b1") + &inner("b1") + "--b--\r\n";
    assert_eq!(guard(message).map(|found| found.parts), Ok(5));
}

#[test]
fn inv_5_a_header_block_of_too_many_fields_is_refused() {
    let block = fields(1_001);
    assert_eq!(
        guard(block.clone() + "\r\nx"),
        Err(Refusal::TooManyHeaderFields)
    );
    assert_eq!(guard(in_a_part(&block)), Err(Refusal::TooManyHeaderFields));
}

#[test]
fn inv_5_a_header_line_that_is_too_long_is_refused() {
    let block = line(4_097);
    assert_eq!(
        guard(block.clone() + "\r\nx"),
        Err(Refusal::HeaderLineTooLong)
    );
    assert_eq!(guard(in_a_part(&block)), Err(Refusal::HeaderLineTooLong));
}

#[test]
fn a_header_block_with_no_end_is_refused() {
    for message in [
        "",
        "Subject",
        "Subject: x",
        "Subject: x\r\n",
        "Subject: x\r\n\r",
    ] {
        assert_eq!(guard(message), Err(Refusal::HeaderBlockUnterminated));
    }
}
