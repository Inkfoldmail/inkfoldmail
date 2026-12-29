//! `KeyLookup/query` (SCR-061, section 13). It is no standard `/query`: no filter, ids or state.
//!
//! What holds the address has no `Debug`, so that none comes into a log (INV-7).

use serde::de::{Deserializer, Error as _};
use serde::{Deserialize, Serialize};

use crate::{AccountId, Bytes, Error};

/// The address whose keys are looked up: a text of 3 to 254 bytes. Nothing checks here that it is an address.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct LookupAddress(String);

/// [`Error::WrongShape`] for too few or too many bytes.
impl TryFrom<String> for LookupAddress {
    type Error = Error;

    fn try_from(text: String) -> Result<Self, Error> {
        if !(3..=254).contains(&text.len()) {
            return Err(Error::WrongShape);
        }
        Ok(Self(text))
    }
}

impl From<LookupAddress> for String {
    fn from(address: LookupAddress) -> Self {
        address.0
    }
}

impl LookupAddress {
    #[must_use]
    pub fn get(&self) -> &str {
        &self.0
    }
}

/// The arguments of `KeyLookup/query`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct KeyLookupQuery {
    pub account_id: AccountId,
    pub address: LookupAddress,
}

/// The answer to `KeyLookup/query`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct KeyLookupAnswer {
    pub account_id: AccountId,
    pub address: LookupAddress,
    /// 0 to 8 `OpenPGP` certificates. **None is proven to be that of the address.** Nothing found, a refused
    /// address and a host that does not answer give the same empty list.
    #[serde(deserialize_with = "at_most_eight")]
    pub keys: Vec<Bytes>,
}

fn at_most_eight<'de, D: Deserializer<'de>>(input: D) -> Result<Vec<Bytes>, D::Error> {
    let keys = Vec::deserialize(input)?;
    if keys.len() > 8 {
        return Err(D::Error::custom("more than 8 certificates"));
    }
    Ok(keys)
}
