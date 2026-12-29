use inkfold_wire::{Error, write};
use proptest::collection::{btree_map, btree_set, vec};
use proptest::prelude::*;
use proptest::sample::Index;
use serde::de::IgnoredAny;

use crate::support::{Mail, read_as};

fn mail() -> impl Strategy<Value = Mail> {
    let fields = || {
        (
            any::<String>(),
            any::<u8>(),
            btree_map(any::<String>(), any::<bool>(), 0..4),
        )
    };
    let leaf = fields().prop_map(|(id, size, flags)| Mail {
        id,
        size,
        flags,
        parts: Vec::new(),
    });
    leaf.prop_recursive(4, 32, 4, move |inner| {
        (fields(), vec(inner, 0..4)).prop_map(|((id, size, flags), parts)| Mail {
            id,
            size,
            flags,
            parts,
        })
    })
}

fn escaped(key: &str) -> String {
    key.encode_utf16()
        .map(|unit| format!("\\u{unit:04x}"))
        .collect::<Vec<_>>()
        .concat()
}

/// Puts a value next to others in an array or an object.
fn wrap(inner: &str, level: (bool, bool, bool)) -> String {
    let (object, before, after) = level;
    let (open, name, close) = if object {
        ("{", r#""in":"#, "}")
    } else {
        ("[", "", "]")
    };
    let before = match (before, object) {
        (false, _) => "",
        (true, true) => r#""a":[{"k":1}],"#,
        (true, false) => r#"[{"k":1}],"#,
    };
    let after = match (after, object) {
        (false, _) => "",
        (true, true) => r#","z":null"#,
        (true, false) => ",null",
    };
    format!("{open}{before}{name}{inner}{after}{close}")
}

proptest! {
    #[test]
    fn a_value_written_and_read_again_is_the_same(value in mail()) {
        let bytes = write(&value).unwrap();
        prop_assert_eq!(read_as::<Mail>(bytes), Ok(value));
    }

    #[test]
    fn inv_5_arbitrary_bytes_never_panic(bytes in vec(any::<u8>(), 0..200)) {
        let _ignored = read_as::<Mail>(&bytes);
        let _ignored = read_as::<IgnoredAny>(&bytes);
    }

    #[test]
    fn inv_5_arbitrary_json_like_text_never_panics(text in r#"([\[\]{}:,\\0-9e.-]|"|"[a-z]{0,2}":?|null|true){0,40}"#) {
        let _ignored = read_as::<Mail>(&text);
        let _ignored = read_as::<IgnoredAny>(&text);
    }

    #[test]
    fn one_repeated_key_is_refused_at_any_place_and_depth(
        keys in btree_set("[a-zé\u{1f600}]{0,3}", 1..8),
        (original, place) in any::<(Index, Index)>(),
        escape in any::<bool>(),
        levels in vec(any::<(bool, bool, bool)>(), 0..20),
    ) {
        let document = |keys: &[String]| {
            let members: Vec<_> = keys.iter().map(|key| format!(r#""{key}":0"#)).collect();
            let object = format!("{{{}}}", members.join(","));
            levels.iter().fold(object, |inner, level| wrap(&inner, *level))
        };
        let mut keys: Vec<_> = keys.into_iter().collect();
        prop_assert!(read_as::<IgnoredAny>(document(&keys)).is_ok());
        let key = original.get(&keys).clone();
        let key = if escape { escaped(&key) } else { key };
        keys.insert(place.index(keys.len() + 1), key);
        prop_assert_eq!(read_as::<IgnoredAny>(document(&keys)).unwrap_err(), Error::DuplicateKey);
    }
}
