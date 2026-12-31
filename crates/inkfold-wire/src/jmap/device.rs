//! `Device/get`, `/set`, `/revoke` and `/renewCert` (SCR-061, section 10).

use std::collections::BTreeMap;

use serde::de::{Deserializer, Error as _};
use serde::{Deserialize, Serialize};

use super::{EncName, Get, GetAnswer, Given, SetError, Updated, closed_list, never_null};
use crate::{AccountId, Bytes, DeviceId, UnsignedInt};

closed_list! {
    /// The members of a [`DeviceObject`].
    pub enum DeviceProperty {
        Id = "id",
        EncName = "encName",
        Created = "created",
        Revoked = "revoked",
        Cert = "cert",
    }
}

/// The arguments of `Device/get`.
pub type DeviceGet = Get<Option<Vec<DeviceId>>, DeviceProperty>;

/// The answer to `Device/get`.
pub type DeviceGetAnswer = GetAnswer<DeviceObject, DeviceId>;

/// A device of an account. A member that was not asked for is left out.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DeviceObject {
    pub id: DeviceId,
    #[serde(default, skip_serializing_if = "Given::is_absent")]
    pub enc_name: Given<EncName>,
    /// Whole seconds since 1970-01-01 UTC.
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub created: Option<UnsignedInt>,
    /// **The word of the vault, which nobody signed.** It is shown beside the signed device list, not in place of
    /// it.
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub revoked: Option<bool>,
    /// The certificate in DER, in public mode only.
    #[serde(default, skip_serializing_if = "Given::is_absent")]
    pub cert: Given<Bytes>,
}

/// The arguments of `Device/set`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DeviceSet {
    pub account_id: AccountId,
    pub update: BTreeMap<DeviceId, DevicePatch>,
}

/// What changes in a device: its name, which `null` takes away.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DevicePatch {
    #[serde(default, skip_serializing_if = "Given::is_absent")]
    pub enc_name: Given<EncName>,
}

/// The answer to `Device/set`. Every member is there, empty when there is nothing to say.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DeviceSetAnswer {
    pub account_id: AccountId,
    pub updated: BTreeMap<DeviceId, Updated>,
    pub not_updated: BTreeMap<DeviceId, SetError>,
}

/// The arguments of `Device/revoke`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DeviceRevoke {
    pub account_id: AccountId,
    /// 1 to 16.
    #[serde(deserialize_with = "one_to_sixteen")]
    pub ids: Vec<DeviceId>,
}

/// The answer to `Device/revoke`. Every member is there, empty when there is nothing to say.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DeviceRevokeAnswer {
    pub account_id: AccountId,
    pub revoked: Vec<DeviceId>,
    pub not_revoked: BTreeMap<DeviceId, SetError>,
}

/// The arguments of `Device/renewCert`. The device is the one that calls.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DeviceRenewCert {
    pub account_id: AccountId,
}

/// The answer to `Device/renewCert`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DeviceRenewCertAnswer {
    pub account_id: AccountId,
    /// The new certificate in DER, for the same public key.
    pub cert: Bytes,
}

pub(super) fn one_to_sixteen<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    input: D,
) -> Result<Vec<T>, D::Error> {
    let ids = Vec::deserialize(input)?;
    if !(1..=16).contains(&ids.len()) {
        return Err(D::Error::custom("not 1 to 16 ids"));
    }
    Ok(ids)
}
