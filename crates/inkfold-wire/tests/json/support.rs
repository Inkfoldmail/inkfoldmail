use std::collections::BTreeMap;

use inkfold_wire::{Budget, Error, read};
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
