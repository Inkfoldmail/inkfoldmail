use super::*;

/// Every constant of the registry beside its string, written out a second time.
const REGISTRY: [(&str, &str); 5] = [
    (ENVELOPE, "inkfoldmail/v1/envelope"),
    (SUBMISSION, "inkfoldmail/v1/submission"),
    (EDGE_SEAL, "inkfoldmail/v1/edge-seal"),
    (THREAD_HMAC, "inkfoldmail/v1/thread-hmac"),
    (KEYBUNDLE.0, "inkfoldmail/v1/sig/keybundle"),
];

/// Two labels for the tests of `fields`. In the product neither stands before fields.
impl Label {
    pub(crate) const ENVELOPE: Self = Self(ENVELOPE);
    pub(crate) const SUBMISSION: Self = Self(SUBMISSION);
}

/// Every pair in which the first label is the start of the second.
const STARTS_OF_ANOTHER: [(&str, &str); 0] = [];

/// The one known label outside the registry. It stays in `inkfold-authsvc`.
const OUTSIDE: &str = "inkfoldmail/opaque/v1";

/// Every ordered pair of two different entries.
fn pairs() -> impl Iterator<Item = (&'static str, &'static str)> {
    REGISTRY.iter().enumerate().flat_map(|(i, (a, _))| {
        REGISTRY
            .iter()
            .enumerate()
            .filter(move |(j, _)| i != *j)
            .map(move |(_, (b, _))| (*a, *b))
    })
}

#[test]
fn every_label_has_exactly_the_listed_string() {
    for (label, listed) in REGISTRY {
        assert_eq!(label, listed);
    }
}

#[test]
fn no_two_labels_are_equal() {
    for (a, b) in pairs() {
        assert_ne!(a, b);
    }
}

#[test]
fn every_byte_is_printable_ascii() {
    for (label, _) in REGISTRY {
        assert!(
            label.bytes().all(|b| (b'!'..=b'~').contains(&b)),
            "{label:?}"
        );
    }
}

#[test]
fn the_labels_that_start_another_are_exactly_the_listed_pairs() {
    let found: Vec<_> = pairs().filter(|(a, b)| b.starts_with(a)).collect();
    assert_eq!(found, STARTS_OF_ANOTHER);
}

#[test]
fn no_label_in_the_source_is_left_out_of_this_test() {
    let source = include_str!("../labels.rs");
    assert_eq!(source.matches("\"inkfoldmail/").count(), REGISTRY.len());
    // Also counts a label written with an escape, under another beginning, or as another's name.
    assert_eq!(source.matches("const ").count(), REGISTRY.len());
}

#[test]
fn the_one_label_outside_the_registry_is_not_in_it() {
    for (label, _) in REGISTRY {
        assert_ne!(label, OUTSIDE);
    }
}
