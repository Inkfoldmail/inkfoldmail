use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use inkfold_wire::{Budget, Error, read};

use crate::support::{AMPLE, Lax, Mail, read_as};

#[test]
fn a_key_given_twice_is_refused_in_a_struct() {
    assert!(read_as::<Mail>(r#"{"id":"a","size":1}"#).is_ok());
    let twice = read_as::<Mail>(r#"{"id":"a","id":"a"}"#);
    assert_eq!(twice, Err(Error::DuplicateKey));
}

#[test]
fn a_key_given_twice_is_refused_in_a_map() {
    assert!(read_as::<Mail>(r#"{"flags":{"x":true,"y":true}}"#).is_ok());
    let twice = read_as::<Mail>(r#"{"flags":{"x":true,"x":true}}"#);
    assert_eq!(twice, Err(Error::DuplicateKey));
}

#[test]
fn a_key_given_twice_is_refused_deep_inside() {
    let deep = |last| {
        format!(r#"{{"parts":[{{}},{{"parts":[{{"flags":{{"x":true,"{last}":true}}}}]}}]}}"#)
    };
    assert!(read_as::<Mail>(deep("y")).is_ok());
    assert_eq!(read_as::<Mail>(deep("x")), Err(Error::DuplicateKey));
}

#[test]
fn a_key_given_twice_is_refused_in_a_value_the_type_skips() {
    let skipped = |last| format!(r#"{{"id":"a","new":[{{"x":1,"{last}":2}}]}}"#);
    assert!(read_as::<Lax>(skipped("y")).is_ok());
    assert_eq!(read_as::<Lax>(skipped("x")), Err(Error::DuplicateKey));
}

#[test]
fn keys_are_compared_after_decoding() {
    let twice = read_as::<BTreeMap<String, u8>>(r#"{"a":1,"\u0061":2}"#);
    assert_eq!(twice, Err(Error::DuplicateKey));
    // No case folding and no Unicode normalisation: these are three keys.
    let apart = read_as::<BTreeMap<String, u8>>(r#"{"é":1,"e\u0301":2,"É":3}"#);
    assert_eq!(apart.unwrap().len(), 3);
}

#[test]
fn the_same_key_may_stand_in_two_objects() {
    assert!(read_as::<Mail>(r#"{"id":"a","parts":[{"id":"a"},{"id":"a"}]}"#).is_ok());
    assert!(
        read_as::<BTreeMap<String, BTreeMap<String, u8>>>(r#"{"a":{"a":1},"b":{"a":1}}"#).is_ok()
    );
}

/// Not a promise: the crate documentation rules such key types out. When this fails, change it there too.
#[test]
fn known_limit_two_texts_of_one_i128_key_are_not_seen_as_duplicates() {
    let merged = read_as::<BTreeMap<i128, u8>>(r#"{"0":1,"-0":2}"#);
    assert_eq!(merged, Ok(BTreeMap::from([(0, 2)])));
}

/// 200,000 keys are 2 * 10^10 comparisons for a search through a list, which takes minutes.
#[test]
fn inv_5_many_keys_do_not_cost_the_square_of_their_number() {
    let members: Vec<_> = (0..200_000).map(|key| format!(r#""{key}":0"#)).collect();
    let input = format!("{{{}}}", members.join(","));
    let mut budget = Budget {
        bytes: input.len(),
        items: members.len(),
        ..AMPLE
    };
    let start = Instant::now();
    let read = read::<BTreeMap<String, u8>>(input.as_bytes(), &mut budget);
    assert_eq!(read.unwrap().len(), 200_000);
    assert!(start.elapsed() < Duration::from_secs(20));
}
