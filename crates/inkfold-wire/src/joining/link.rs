//! The bodies of `/link/*` (SCR-071, decision 3).

use serde::{Deserialize, Serialize};

use crate::{Error, FixedBytes, SignedDeviceList, UnsignedInt, never_null};

/// The signed hand-over of the new device.
pub type Handover = FixedBytes<1432>;

/// The body of `/link/create`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct LinkCreate {
    /// The public half.
    pub link_key: FixedBytes<32>,
}

/// The answer to `/link/create`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkCreateAnswer {
    /// Whole seconds since 1970-01-01 UTC.
    pub expires: UnsignedInt,
}

/// The body of `/link/device`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkDevice {
    pub handover: Handover,
}

/// The body of `/link/pending`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct LinkPending {
    pub link_key: FixedBytes<32>,
}

/// The answer to `/link/pending`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkPendingAnswer {
    // SCR-101, point 2: `{"handover":null}` while there is none, and not a bare `null`.
    #[serde(deserialize_with = "Option::deserialize")]
    pub handover: Option<Handover>,
}

/// The body of `/link/reveal`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct LinkReveal {
    pub link_key: FixedBytes<32>,
    /// What the commitment in the QR code was made from.
    pub r: FixedBytes<32>,
}

/// The body of `/link/approve`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct LinkApprove {
    pub link_key: FixedBytes<32>,
    pub sealed: FixedBytes<1268>,
    pub approval: FixedBytes<264>,
    /// The new list.
    pub signed_device_list: SignedDeviceList,
    /// The SHA-256 of the list that this one replaces.
    pub if_unchanged: FixedBytes<32>,
}

/// The answer to `/link/collect`. What is not there yet is left out (SCR-101, point 6).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Collected", into = "Collected")]
pub enum LinkCollected {
    /// `{"state":"waiting"}`, and with `r` once the other device has revealed it.
    Waiting { r: Option<FixedBytes<32>> },
    /// `{"state":"approved","sealed":…,"approval":…,"signedDeviceList":…}`
    Approved(Box<LinkApproved>),
}

/// What the other device made for this one.
#[derive(Clone, PartialEq, Eq)]
pub struct LinkApproved {
    pub sealed: FixedBytes<1268>,
    pub approval: FixedBytes<264>,
    pub signed_device_list: SignedDeviceList,
}

/// The answer in JSON.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Collected {
    state: String,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    r: Option<FixedBytes<32>>,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    sealed: Option<FixedBytes<1268>>,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    approval: Option<FixedBytes<264>>,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    signed_device_list: Option<SignedDeviceList>,
}

const WAITING: &str = "waiting";
const APPROVED: &str = "approved";

impl From<LinkCollected> for Collected {
    fn from(answer: LinkCollected) -> Self {
        match answer {
            LinkCollected::Waiting { r } => Self {
                state: WAITING.to_owned(),
                r,
                sealed: None,
                approval: None,
                signed_device_list: None,
            },
            LinkCollected::Approved(made) => Self {
                state: APPROVED.to_owned(),
                r: None,
                sealed: Some(made.sealed),
                approval: Some(made.approval),
                signed_device_list: Some(made.signed_device_list),
            },
        }
    }
}

/// [`Error::WrongShape`] for another state, and for the members of one state beside the other.
impl TryFrom<Collected> for LinkCollected {
    type Error = Error;

    fn try_from(parts: Collected) -> Result<Self, Error> {
        let made = (parts.sealed, parts.approval, parts.signed_device_list);
        match (parts.state.as_str(), parts.r, made) {
            (WAITING, r, (None, None, None)) => Ok(Self::Waiting { r }),
            (APPROVED, None, (Some(sealed), Some(approval), Some(signed_device_list))) => {
                Ok(Self::Approved(Box::new(LinkApproved {
                    sealed,
                    approval,
                    signed_device_list,
                })))
            }
            _ => Err(Error::WrongShape),
        }
    }
}
