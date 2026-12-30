//! The bodies of `/recovery/*` (SCR-071, decision 6). `/recovery/password/start` has those of
//! `/enrol/password/start`.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::EnrolmentBinding;
use crate::{
    DeviceId, Error, FixedBytes, SignedDeviceList, WrappedAik, WrappedArks, WrappedMek,
    WrappedOpenpgp, WrappedThreadHmac,
};

/// The answer to `/recovery/wrap`.
// SCR-101, point 1: the names of these members, and `hashes`.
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

/// The SHA-256 of all the bytes of each other member of a [`RecoveryWrapAnswer`]: a signed list with its signature.
/// Nothing here compares them.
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

/// The body of `/recovery/device`. Whoever writes one keeps to the rules for `revoke` too: this type does not check
/// them.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RecoveryDeviceParts", rename_all = "camelCase")]
pub struct RecoveryDevice {
    pub device_id: DeviceId,
    pub device_public_key: FixedBytes<32>,
    pub registration_upload: FixedBytes<192>,
    /// The new list.
    pub signed_device_list: SignedDeviceList,
    /// 0 to 16 devices, none twice and not the new one.
    pub revoke: Vec<DeviceId>,
    /// The SHA-256 of all the bytes of the list that the new one replaces.
    pub if_unchanged: FixedBytes<32>,
}

/// The body before `revoke` is looked at.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RecoveryDeviceParts {
    device_id: DeviceId,
    device_public_key: FixedBytes<32>,
    registration_upload: FixedBytes<192>,
    signed_device_list: SignedDeviceList,
    revoke: Vec<DeviceId>,
    if_unchanged: FixedBytes<32>,
}

/// [`Error::WrongShape`] for a `revoke` against its rules (SCR-101, point 4).
impl TryFrom<RecoveryDeviceParts> for RecoveryDevice {
    type Error = Error;

    fn try_from(parts: RecoveryDeviceParts) -> Result<Self, Error> {
        let ids: BTreeSet<_> = parts.revoke.iter().collect();
        if parts.revoke.len() > 16
            || ids.len() != parts.revoke.len()
            || ids.contains(&parts.device_id)
        {
            return Err(Error::WrongShape);
        }
        Ok(Self {
            device_id: parts.device_id,
            device_public_key: parts.device_public_key,
            registration_upload: parts.registration_upload,
            signed_device_list: parts.signed_device_list,
            revoke: parts.revoke,
            if_unchanged: parts.if_unchanged,
        })
    }
}
