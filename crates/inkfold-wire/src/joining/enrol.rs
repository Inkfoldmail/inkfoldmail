//! The bodies of `/enrol/*` (SCR-070, decision 6).

use serde::{Deserialize, Serialize};

use crate::{
    DeviceId, FixedBytes, WrappedAik, WrappedArks, WrappedMek, WrappedOpenpgp, WrappedThreadHmac,
};

/// The binding of SCR-070, decision 6, with its signature.
pub type EnrolmentBinding = FixedBytes<244>;

/// The body of `/enrol/password/start` and of `/recovery/password/start`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RegistrationStart {
    pub registration_request: FixedBytes<32>,
}

/// The answer to a [`RegistrationStart`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RegistrationStartAnswer {
    pub registration_response: FixedBytes<64>,
}

/// The body of `/enrol/account`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct EnrolAccount {
    pub device_id: DeviceId,
    pub device_public_key: FixedBytes<32>,
    pub registration_upload: FixedBytes<192>,
    pub recovery_public_key: FixedBytes<32>,
    pub wrapped_arks: WrappedArks,
    pub wrapped_openpgp: WrappedOpenpgp,
    pub wrapped_mek: WrappedMek,
    pub wrapped_thread_hmac: WrappedThreadHmac,
    pub wrapped_aik: WrappedAik,
    /// A list of one device, which always has this length.
    pub signed_device_list: FixedBytes<247>,
    pub enrolment_binding: EnrolmentBinding,
}
