#![forbid(unsafe_code)]
//! The memory of the values read from the body of a request (SCR-060, decision 2). Alone in its file, so that the
//! process holds nothing else.

use std::process::Command;

use inkfold_wire::{Budget, Request, read};

/// The memory of this process that is in use, in bytes. An allocator that counts would take `unsafe`.
fn resident() -> usize {
    let id = std::process::id().to_string();
    let output = Command::new("ps").args(["-o", "rss=", "-p", &id]).output();
    let text = String::from_utf8(output.unwrap().stdout).unwrap();
    text.trim().parse::<usize>().unwrap() * 1_024
}

/// The starting values of SCR-060, decision 2: 65,536 items. 32,000 objects with one member each are 64,000.
#[test]
fn many_small_objects_take_far_more_than_twice_their_length() {
    let objects = vec![r#"{"a":1}"#; 32_000].join(",");
    let body = format!(r#"{{"using":[],"methodCalls":[["A/a",{{"list":[{objects}]}},"a"]]}}"#);
    let mut budget = Budget {
        bytes: 1_048_576,
        items: 65_536,
        depth: 16,
    };
    let before = resident();
    let request: Request = read(body.as_bytes(), &mut budget).unwrap();
    let grown = resident().saturating_sub(before);
    assert_eq!(request.method_calls[0].1.count("list"), 32_000);
    let said = format!(
        "{} bytes of JSON take {grown} bytes, {} times as much",
        body.len(),
        grown / body.len()
    );
    println!("{said}");
    assert!(cfg!(not(target_os = "linux")), "TEMPORARY, to show the number: {said}");
    // What a share counts is twice the length. Card T18b2 has to answer for the rest.
    assert!((2..200).contains(&(grown / body.len())), "{said}");
}
