//! The search that SCR-053, decision 5, owes: [`read`](inkfold_wire::read) does not see a bare integer in a
//! wire struct of the API, and a number above 2^53 − 1 then reaches a client that rounds it.

use std::path::Path;

use crate::rule_on_types::{sources, words};

const BARE: [&str; 8] = ["u64", "i64", "usize", "isize", "u128", "i128", "f32", "f64"];

fn bare(source: &str) -> Vec<&str> {
    let mut found = words(source);
    found.retain(|word| BARE.contains(word));
    found
}

#[test]
fn no_wire_type_of_the_api_has_a_bare_number() {
    let sources = sources(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src")).unwrap();
    let of_the_api = |path: &str| path.contains("/src/jmap/") || path.ends_with("/src/jmap.rs");
    let mut files = 0;
    for (path, text) in sources {
        if of_the_api(&path.replace('\\', "/")) {
            files += 1;
            assert_eq!(bare(&text), Vec::<&str>::new(), "{path}");
        }
    }
    assert!(files >= 4, "{files} files");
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
