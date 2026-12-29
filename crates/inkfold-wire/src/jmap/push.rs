//! `PushSubscription/get` and `/set` (SCR-061, section 11).
//!
//! What holds a `handle` has no `Debug`, so that none comes into a log (INV-7).

use std::collections::BTreeMap;

use serde::de::Deserializer;
use serde::{Deserialize, Serialize};

use super::key::at_most_one;
use super::{Get, GetAnswer, SetError, closed_list, never_null};
use crate::{AccountId, CreationId, DeviceId, FixedBytes};

closed_list! {
    /// The members of a [`PushObject`]. `handle` is none: it is never returned.
    pub enum PushProperty {
        Id = "id",
    }
}

/// The arguments of `PushSubscription/get`.
pub type PushGet = Get<Option<Vec<DeviceId>>, PushProperty>;

/// The answer to `PushSubscription/get`. An empty list means that the device registers again.
pub type PushGetAnswer = GetAnswer<PushObject, DeviceId>;

/// The subscription of the device that calls.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PushObject {
    /// That of the device.
    pub id: DeviceId,
}

/// The arguments of `PushSubscription/set`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PushSet {
    pub account_id: AccountId,
    /// At most one, which replaces the old one.
    #[serde(
        default,
        deserialize_with = "one_subscription",
        skip_serializing_if = "Option::is_none"
    )]
    pub create: Option<BTreeMap<CreationId, PushCreate>>,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub destroy: Option<Vec<DeviceId>>,
}

/// A new subscription.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PushCreate {
    /// From the relay (spec B5.8). It is in no answer.
    pub handle: FixedBytes<32>,
}

/// The answer to `PushSubscription/set`. Every member is there, empty when there is nothing to say.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PushSetAnswer {
    pub account_id: AccountId,
    pub created: BTreeMap<CreationId, PushObject>,
    pub not_created: BTreeMap<CreationId, SetError>,
    pub destroyed: Vec<DeviceId>,
    pub not_destroyed: BTreeMap<DeviceId, SetError>,
}

/// Never `null`.
fn one_subscription<'de, D: Deserializer<'de>>(
    input: D,
) -> Result<Option<BTreeMap<CreationId, PushCreate>>, D::Error> {
    at_most_one(input).map(Some)
}
