//! The search that SCR-053, decision 5, owes: [`read`](inkfold_wire::read) does not see a bare integer in a
//! wire struct of the API, and a number above 2^53 − 1 then reaches a client that rounds it.
//!
//! It reads every file under `src/`. The files that need such a word are listed with the words they may have.
//! Known limits: a type alias or a macro of another file hides the number from it, and in a file of the list it
//! passes over each word that the file may have, so over a `usize` or a `serde_json::Value` in a struct of
//! `envelope.rs`.

use std::path::Path;

use crate::rule_on_types::{sources, words};

const BARE: [&str; 17] = [
    "u64",
    "i64",
    "usize",
    "isize",
    "u128",
    "i128",
    "f32",
    "f64",
    "NonZero",
    "NonZeroU64",
    "NonZeroI64",
    "NonZeroUsize",
    "NonZeroIsize",
    "NonZeroU128",
    "NonZeroI128",
    "Duration",
    // Its `Value` and `Number` hold any number.
    "serde_json",
];

/// The files that may have some of the words, each below `src/`: the types that keep a number in its limits,
/// lengths and counts, and the strict reader itself.
const MAY: [(&str, &[&str]); 7] = [
    ("bytes.rs", &["usize"]),
    ("envelope.rs", &["usize", "serde_json"]),
    ("ids.rs", &["i64", "u128", "usize"]),
    ("integers.rs", &["i64", "u64"]),
    ("json.rs", &["usize", "i64", "u64", "f64", "serde_json"]),
    (
        "objects.rs",
        &[
            "usize",
            "i64",
            "u64",
            "i128",
            "u128",
            "f32",
            "f64",
            "serde_json",
        ],
    ),
    ("text.rs", &["usize"]),
];

fn bare(source: &str) -> Vec<&str> {
    let mut found = words(source);
    found.retain(|word| BARE.contains(word));
    found
}

#[test]
fn no_wire_type_of_the_api_has_a_bare_number() {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let (mut files, mut listed) = (0, 0);
    for (path, text) in sources(&folder).unwrap() {
        let below = Path::new(&path).strip_prefix(&folder).unwrap();
        let may = MAY.iter().find(|(file, _)| below == Path::new(file));
        let mut found = bare(&text);
        if let Some((_, words)) = may {
            listed += 1;
            found.retain(|word| !words.contains(word));
        } else {
            files += 1;
        }
        assert_eq!(found, Vec::<&str>::new(), "{path}");
    }
    assert!(files >= 4, "{files} files");
    assert_eq!(listed, MAY.len(), "a file of the list is gone");
}

/// Not a promise: the word reader knows no types.
#[test]
fn known_limit_an_alias_of_another_file_is_not_seen() {
    assert_eq!(bare("struct T { a: crate::Wide }"), Vec::<&str>::new());
}

#[test]
fn the_search_finds_each_bare_number() {
    for name in BARE {
        for planted in [
            "struct T { a: NAME }",
            "struct T(Vec<Option<NAME>>);",
            "struct T { a: BTreeMap<EmailId,NAME>, b: u8 }",
            "type A = core::primitive::NAME;",
            "#[serde(from = \"a\")] struct T { /* a */ a: NAME, // b\n}",
        ] {
            let planted = planted.replace("NAME", name);
            assert_eq!(bare(&planted), [name], "{planted}");
        }
        for passed in [
            "// NAME\nstruct T;",
            "/// `NAME`\nstruct T;",
            "/* NAME */ struct T;",
            "const A: &str = \"NAME\";",
            "struct T { NAME_a: u32 }",
        ] {
            let passed = passed.replace("NAME", name);
            assert_eq!(bare(&passed), Vec::<&str>::new(), "{passed}");
        }
    }
}
