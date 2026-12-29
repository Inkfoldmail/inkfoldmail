use std::collections::BTreeMap;
use std::fmt::Debug;

use inkfold_wire::{Budget, Error, read, write};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

pub const AMPLE: Budget = Budget {
    bytes: 1 << 20,
    items: 1 << 16,
    depth: 100,
};

/// A struct, a list and maps, as in the examples of B5.6.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Mail {
    pub id: String,
    pub size: u8,
    pub flags: BTreeMap<String, bool>,
    pub parts: Vec<Mail>,
}

/// A type that breaks the duty and skips what it does not know.
#[derive(Debug, PartialEq, Eq, Deserialize)]
pub struct Lax {
    pub id: String,
}

pub fn read_as<T: DeserializeOwned>(input: impl AsRef<[u8]>) -> Result<T, Error> {
    read(input.as_ref(), &mut AMPLE.clone())
}

/// The value is read from its object form and refused in each of the others, at the top level and inside a
/// list, a map and an `Option`.
pub fn assert_object_only<T>(value: &T, object: &str, arrays: &[&str])
where
    T: Clone + Debug + PartialEq + DeserializeOwned,
{
    type Nested<T> = Vec<BTreeMap<String, Option<T>>>;
    let nest = |inner: &str| format!(r#"[{{}},{{"in":{inner}}}]"#);

    assert_eq!(read_as::<T>(object).as_ref(), Ok(value), "{object}");
    let inside = BTreeMap::from([("in".to_owned(), Some(value.clone()))]);
    let nested = read_as::<Nested<T>>(nest(object));
    assert_eq!(nested, Ok(vec![BTreeMap::new(), inside]), "{object}");
    for array in arrays {
        assert_eq!(read_as::<T>(array), Err(Error::WrongShape), "{array}");
        let nested = read_as::<Nested<T>>(nest(array));
        assert_eq!(nested, Err(Error::WrongShape), "{array}");
    }
}

/// Reads `text` and writes it again: the same bytes.
pub fn assert_same_text<T: Serialize + DeserializeOwned>(text: &str) {
    let written = read_as::<T>(text).and_then(|value| write(&value));
    assert_eq!(written.as_deref(), Ok(text.as_bytes()), "{text}");
}

pub fn assert_refused<T: DeserializeOwned>(texts: &[&str]) {
    for text in texts {
        let error = read_as::<T>(text).err();
        assert_eq!(error, Some(Error::WrongShape), "{text}");
    }
}

/// Reads the text by plain `serde_json`, whose error [`read`] never shows: it must not quote the text (INV-7).
pub fn assert_error_hides<T: DeserializeOwned>(text: &str) {
    let error = serde_json::from_str::<T>(&format!("\"{text}\"")).err();
    let shown = error.map(|error| format!("{error} {error:?}"));
    assert!(shown.is_some_and(|shown| !shown.contains(text)));
}
