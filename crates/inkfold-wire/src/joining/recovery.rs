//! The bodies of `/recovery/*` (SCR-071, decision 6). `/recovery/password/start` has those of
//! `/enrol/password/start`.

use std::collections::BTreeSet;

use serde::de::{Deserializer, Error as _};
use serde::{Deserialize, Serialize};

use super::EnrolmentBinding;
use crate::{
    DeviceId, FixedBytes, SignedDeviceList, WrappedAik, WrappedArks, WrappedMek, WrappedOpenpgp,
    WrappedThreadHmac,
};

/// The answer to `/recovery/wrap`.
// SCR-101: the names of these members, and `hashes`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RecoveryWrapAnswer {
    pub wrapped_arks: WrappedArks,
    pub wrapped_openpgp: WrappedOpenpgp,
    pub wrapped_mek: WrappedMek,
    pub wrapped_thread_hmac: WrappedThreadHmac,
    pub wrapped_aik: WrappedAik,
    pub signed_device_list: SignedDeviceList,
    pub enrolment_binding: EnrolmentBinding,
    pub hashes: RecoveryHashes,
}

/// The SHA-256 of each other member of a [`RecoveryWrapAnswer`]. Nothing here compares them.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RecoveryHashes {
    pub wrapped_arks: FixedBytes<32>,
    pub wrapped_openpgp: FixedBytes<32>,
    pub wrapped_mek: FixedBytes<32>,
    pub wrapped_thread_hmac: FixedBytes<32>,
    pub wrapped_aik: FixedBytes<32>,
    pub signed_device_list: FixedBytes<32>,
    pub enrolment_binding: FixedBytes<32>,
}

/// The body of `/recovery/device`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RecoveryDevice {
    pub device_id: DeviceId,
    pub device_public_key: FixedBytes<32>,
    pub registration_upload: FixedBytes<192>,
    /// The new list.
    pub signed_device_list: SignedDeviceList,
    /// 0 to 16 devices, none twice. Whoever writes them keeps to that too: this type does not check it.
    // SCR-101: these limits.
    #[serde(deserialize_with = "at_most_sixteen")]
    pub revoke: Vec<DeviceId>,
    /// The SHA-256 of the list that the new one replaces.
    pub if_unchanged: FixedBytes<32>,
}

fn at_most_sixteen<'de, D: Deserializer<'de>>(input: D) -> Result<Vec<DeviceId>, D::Error> {
    let ids = Vec::deserialize(input)?;
    if ids.len() > 16 || ids.iter().collect::<BTreeSet<_>>().len() != ids.len() {
        return Err(D::Error::custom("more than 16 devices, or one twice"));
    }
    Ok(ids)
}
