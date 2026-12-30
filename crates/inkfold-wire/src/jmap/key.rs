//! `Key/get` and `/set` (SCR-061, sections 5 and 9; the four further wraps: SCR-070, decision 4). The vault keeps the bytes and checks none of them.
//!
//! What holds a wrapped key has no `Debug`, so that no wrapped key comes into a log (INV-7).

use std::collections::BTreeMap;

use serde::de::{Deserializer, Error as _};
use serde::{Deserialize, Serialize};

use super::{Get, GetAnswer, Given, SetError, Updated, closed_list, never_null};
use crate::{AccountId, AnyId, BytesBetween, Error, FixedBytes, Singleton};

closed_list! {
    /// The members of a [`KeyObject`].
    pub enum KeyProperty {
        Id = "id",
        SubmissionKey = "submissionKey",
        KeyBundle = "keyBundle",
        SignedDeviceList = "signedDeviceList",
        WrappedArks = "wrappedArks",
        WrappedOpenpgp = "wrappedOpenpgp",
        WrappedMek = "wrappedMek",
        WrappedThreadHmac = "wrappedThreadHmac",
        WrappedAik = "wrappedAik",
    }
}

/// The signed container of SCR-049.
pub type KeyBundle = BytesBetween<1, 16_384>;

/// The signed list of the devices. No accepted text says yet what its bytes are.
pub type SignedDeviceList = BytesBetween<1, 16_384>;

/// One recovery `WrappedArk` (SCR-007, part 1).
pub type WrappedArks = FixedBytes<213>;

/// The wrapped `OpenPGP` key (SCR-070, decision 4). The lengths of all four are those of SCR-007, Change 10.
pub type WrappedOpenpgp = BytesBetween<97, 65_632>;

/// The wrapped MEK.
pub type WrappedMek = FixedBytes<126>;

/// The wrapped key of the thread hints.
pub type WrappedThreadHmac = FixedBytes<132>;

/// The wrapped AIK.
pub type WrappedAik = FixedBytes<124>;

/// The arguments of `Key/get`. Another id than `singleton` is `notFound`.
pub type KeyGet = Get<Option<Vec<AnyId>>, KeyProperty>;

/// The answer to `Key/get`.
pub type KeyGetAnswer = GetAnswer<KeyObject, AnyId>;

/// The keys of an account. A member that was not asked for is left out, and one that the vault does not have is
/// `null`. The last four are never `null`: the vault has them for every account that exists (SCR-081).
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
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub wrapped_openpgp: Option<WrappedOpenpgp>,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub wrapped_mek: Option<WrappedMek>,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub wrapped_thread_hmac: Option<WrappedThreadHmac>,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub wrapped_aik: Option<WrappedAik>,
}

/// The arguments of `Key/set`. They are read only if `ifUnchanged` has exactly the members of the patch, or none
/// if there is no patch. Whoever writes one keeps to that too: this type does not check it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "KeySetParts", rename_all = "camelCase")]
pub struct KeySet {
    pub account_id: AccountId,
    /// What the device read before it made the patch.
    pub if_unchanged: KeyHashes,
    /// At most one patch. Another id than `singleton` is `notFound`.
    pub update: BTreeMap<AnyId, KeyPatch>,
}

/// The arguments of `Key/set` before the two members are compared.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct KeySetParts {
    account_id: AccountId,
    if_unchanged: KeyHashes,
    #[serde(deserialize_with = "at_most_one")]
    update: BTreeMap<AnyId, KeyPatch>,
}

/// [`Error::WrongShape`] if `ifUnchanged` does not name exactly what the patch replaces. Otherwise a handler that
/// compares the hashes it was given would overwrite a member that has none.
impl TryFrom<KeySetParts> for KeySet {
    type Error = Error;

    fn try_from(parts: KeySetParts) -> Result<Self, Error> {
        let patch = parts.update.values().next();
        let named = &parts.if_unchanged;
        let named = [
            !named.key_bundle.is_absent(),
            !named.signed_device_list.is_absent(),
            !named.wrapped_arks.is_absent(),
            !named.wrapped_openpgp.is_absent(),
            !named.wrapped_mek.is_absent(),
            !named.wrapped_thread_hmac.is_absent(),
            !named.wrapped_aik.is_absent(),
        ];
        let replaced = [
            patch.is_some_and(|patch| patch.key_bundle.is_some()),
            patch.is_some_and(|patch| patch.signed_device_list.is_some()),
            patch.is_some_and(|patch| patch.wrapped_arks.is_some()),
            patch.is_some_and(|patch| patch.wrapped_openpgp.is_some()),
            patch.is_some_and(|patch| patch.wrapped_mek.is_some()),
            patch.is_some_and(|patch| patch.wrapped_thread_hmac.is_some()),
            patch.is_some_and(|patch| patch.wrapped_aik.is_some()),
        ];
        if named != replaced {
            return Err(Error::WrongShape);
        }
        Ok(Self {
            account_id: parts.account_id,
            if_unchanged: parts.if_unchanged,
            update: parts.update,
        })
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
    #[serde(default, skip_serializing_if = "Given::is_absent")]
    pub wrapped_openpgp: Given<FixedBytes<32>>,
    #[serde(default, skip_serializing_if = "Given::is_absent")]
    pub wrapped_mek: Given<FixedBytes<32>>,
    #[serde(default, skip_serializing_if = "Given::is_absent")]
    pub wrapped_thread_hmac: Given<FixedBytes<32>>,
    #[serde(default, skip_serializing_if = "Given::is_absent")]
    pub wrapped_aik: Given<FixedBytes<32>>,
}

/// The keys that a client replaces, all in one transaction. None can be taken away.
///
/// Of the five wraps only `wrappedOpenpgp` can be replaced. The other four are read so that the handler can answer
/// `forbidden`, always (SCR-070, decision 4), and not `invalidArguments`.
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
    /// Always `forbidden`.
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub wrapped_arks: Option<WrappedArks>,
    /// Only with an access token that came from a login, else `forbidden`. The type does not know the token.
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub wrapped_openpgp: Option<WrappedOpenpgp>,
    /// Always `forbidden`.
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub wrapped_mek: Option<WrappedMek>,
    /// Always `forbidden`.
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub wrapped_thread_hmac: Option<WrappedThreadHmac>,
    /// Always `forbidden`.
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub wrapped_aik: Option<WrappedAik>,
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
