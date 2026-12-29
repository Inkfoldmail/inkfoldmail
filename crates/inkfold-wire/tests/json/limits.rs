use inkfold_wire::{Budget, Error, read};
use serde::de::IgnoredAny;

use crate::support::AMPLE;

/// What a read with this budget gives, and what it leaves.
fn spend(input: &str, mut budget: Budget) -> (Result<(), Error>, Budget) {
    let result = read::<IgnoredAny>(input.as_bytes(), &mut budget);
    (result.map(|_| ()), budget)
}

fn bytes(bytes: usize) -> Budget {
    Budget { bytes, ..AMPLE }
}

fn items(items: usize) -> Budget {
    Budget { items, ..AMPLE }
}

fn depth(depth: usize) -> Budget {
    Budget { depth, ..AMPLE }
}

#[test]
fn inv_5_bytes_are_limited() {
    assert_eq!(spend("[1,2]", bytes(5)).0, Ok(()));
    assert_eq!(spend("[1,2]", bytes(4)).0, Err(Error::BytesSpent));
    assert_eq!(spend("[1] ", bytes(3)).0, Err(Error::BytesSpent));
}

#[test]
fn inv_5_bytes_are_checked_before_parsing() {
    assert_eq!(spend("{\u{0}garbage", bytes(8)).0, Err(Error::BytesSpent));
    assert_eq!(spend("{\u{0}garbage", bytes(9)).0, Err(Error::Malformed));
}

#[test]
fn inv_5_items_are_elements_and_members_at_all_levels() {
    // Two elements, and one of them holds two members.
    for input in [
        r#"[{"a":1,"b":2},3]"#,
        r#"{"a":[1,2],"b":3}"#,
        "[[],[],[],[]]",
    ] {
        assert_eq!(spend(input, items(4)).0, Ok(()), "{input}");
        assert_eq!(spend(input, items(3)).0, Err(Error::ItemsSpent), "{input}");
    }
    assert_eq!(spend("1", items(0)).0, Ok(()));
    assert_eq!(spend("[]", items(0)).0, Ok(()));
    assert_eq!(spend("[1]", items(0)).0, Err(Error::ItemsSpent));
    assert_eq!(spend(r#"{"a":1}"#, items(0)).0, Err(Error::ItemsSpent));
}

#[test]
fn inv_5_depth_is_limited() {
    for input in ["[[[]]]", r#"{"a":{"b":{}}}"#, r#"[{"a":[]}]"#] {
        assert_eq!(spend(input, depth(3)).0, Ok(()), "{input}");
        assert_eq!(spend(input, depth(2)).0, Err(Error::DepthSpent), "{input}");
    }
    assert_eq!(spend("1", depth(0)).0, Ok(()));
    assert_eq!(spend("[]", depth(0)).0, Err(Error::DepthSpent));
    assert_eq!(spend("{}", depth(0)).0, Err(Error::DepthSpent));
}

#[test]
fn inv_5_neighbours_do_not_add_to_the_depth() {
    assert_eq!(spend(r#"[[],[],{},{},{"a":1}]"#, depth(2)).0, Ok(()));
}

#[test]
fn inv_5_a_budget_without_a_depth_limit_does_not_overflow_the_stack() {
    let input = "[".repeat(100_000) + &"]".repeat(100_000);
    assert_eq!(spend(&input, depth(usize::MAX)).0, Err(Error::Malformed));
}

#[test]
fn inv_5_one_budget_covers_several_calls() {
    let (first, left) = spend(r#"[1,{"a":2}]"#, AMPLE);
    assert_eq!(first, Ok(()));
    let spent = Budget {
        bytes: AMPLE.bytes - 11,
        items: AMPLE.items - 3,
        depth: AMPLE.depth,
    };
    assert_eq!(left, spent);
    // Input that is too long takes nothing.
    assert_eq!(spend("[1,2]", bytes(4)), (Err(Error::BytesSpent), bytes(4)));
}
