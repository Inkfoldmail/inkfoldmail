//! `Key/get` and `/set` (SCR-061, sections 5 and 9). The vault keeps the bytes and checks none of them.
//!
//! What holds `wrappedArks` has no `Debug`, so that no wrapped key comes into a log (INV-7).

use std::collections::BTreeMap;

use serde::de::{Deserializer, Error as _};
use serde::{Deserialize, Serialize};

use super::{Get, GetAnswer, Given, SetError, Updated, closed_list, never_null};
use crate::{AccountId, AnyId, BytesBetween, FixedBytes, Singleton};

closed_list! {
    /// The members of a [`KeyObject`].
    pub enum KeyProperty {
        Id = "id",
        SubmissionKey = "submissionKey",
        KeyBundle = "keyBundle",
        SignedDeviceList = "signedDeviceList",
        WrappedArks = "wrappedArks",
    }
}

/// The signed container of SCR-049.
pub type KeyBundle = BytesBetween<1, 16_384>;

/// The signed list of the devices. No accepted text says yet what its bytes are.
pub type SignedDeviceList = BytesBetween<1, 16_384>;

/// One recovery `WrappedArk` (SCR-007, part 1).
pub type WrappedArks = FixedBytes<213>;

/// The arguments of `Key/get`. Another id than `singleton` is `notFound`.
pub type KeyGet = Get<Option<Vec<AnyId>>, KeyProperty>;

/// The answer to `Key/get`.
pub type KeyGetAnswer = GetAnswer<KeyObject, AnyId>;

/// The keys of an account. A member that was not asked for is left out, and one that the vault does not have is
/// `null`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct KeyObject {
    pub id: Singleton,
    /// The `signed` bytes of the newest `SubmissionKey` frame (SCR-036), or `null` if the vault has none. The
    /// client checks the signature with the key of the edge that it has pinned.
    #[serde(default, skip_serializing_if = "Given::is_absent")]
    pub submission_key: Given<BytesBetween<1, 1_048_572>>,
    #[serde(default, skip_serializing_if = "Given::is_absent")]
    pub key_bundle: Given<KeyBundle>,
    #[serde(default, skip_serializing_if = "Given::is_absent")]
    pub signed_device_list: Given<SignedDeviceList>,
    #[serde(default, skip_serializing_if = "Given::is_absent")]
    pub wrapped_arks: Given<WrappedArks>,
}

/// The arguments of `Key/set`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct KeySet {
    pub account_id: AccountId,
    /// What the device read before it made the patch.
    pub if_unchanged: KeyHashes,
    /// At most one patch. Another id than `singleton` is `notFound`.
    #[serde(deserialize_with = "at_most_one")]
    pub update: BTreeMap<AnyId, KeyPatch>,
}

impl KeySet {
    /// Whether `ifUnchanged` has exactly the members of the patch, or none if there is no patch. If not, the
    /// call is `invalidArguments`: whoever answers it asks this before anything else.
    #[must_use]
    pub fn names_what_it_replaces(&self) -> bool {
        let patch = self.update.values().next();
        let named = &self.if_unchanged;
        [
            !named.key_bundle.is_absent(),
            !named.signed_device_list.is_absent(),
            !named.wrapped_arks.is_absent(),
        ] == [
            patch.is_some_and(|patch| patch.key_bundle.is_some()),
            patch.is_some_and(|patch| patch.signed_device_list.is_some()),
            patch.is_some_and(|patch| patch.wrapped_arks.is_some()),
        ]
    }
}

/// For each member of the patch, the SHA-256 of the bytes that the device read, or `null` if there were none.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct KeyHashes {
    #[serde(default, skip_serializing_if = "Given::is_absent")]
    pub key_bundle: Given<FixedBytes<32>>,
    #[serde(default, skip_serializing_if = "Given::is_absent")]
    pub signed_device_list: Given<FixedBytes<32>>,
    #[serde(default, skip_serializing_if = "Given::is_absent")]
    pub wrapped_arks: Given<FixedBytes<32>>,
}

/// The keys that a client replaces, all in one transaction. None can be taken away.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct KeyPatch {
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub key_bundle: Option<KeyBundle>,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub signed_device_list: Option<SignedDeviceList>,
    /// Only with an access token that came from a login, else `forbidden`. The type does not know the token.
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub wrapped_arks: Option<WrappedArks>,
}

/// The answer to `Key/set`. Every member is there, empty when there is nothing to say.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct KeySetAnswer {
    pub account_id: AccountId,
    pub updated: BTreeMap<Singleton, Updated>,
    pub not_updated: BTreeMap<AnyId, SetError>,
}

/// Reads a map with no entry or one.
pub(super) fn at_most_one<'de, K, V, D>(input: D) -> Result<BTreeMap<K, V>, D::Error>
where
    K: Deserialize<'de> + Ord,
    V: Deserialize<'de>,
    D: Deserializer<'de>,
{
    let entries = BTreeMap::deserialize(input)?;
    if entries.len() > 1 {
        return Err(D::Error::custom("more than one entry"));
    }
    Ok(entries)
}
