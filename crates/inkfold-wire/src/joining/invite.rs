//! `Invite/set` (SCR-070, decision 10).

use std::collections::BTreeMap;

use serde::de::{Deserializer, Error as _};
use serde::{Deserialize, Serialize};

use crate::{
    AccountId, AccountRole, Between, CreationId, FixedBytes, Install, SetError, UnsignedInt,
    never_null,
};

/// The arguments of `Invite/set`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct InviteSet {
    pub account_id: Install,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub create: Option<BTreeMap<CreationId, InviteCreate>>,
    /// The invites to withdraw, each by the id of its account.
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub destroy: Option<Vec<AccountId>>,
}

/// A new invite and its account.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct InviteCreate {
    /// Drawn by the client that invites. A taken one is `invalidProperties`.
    pub account_uuid: AccountId,
    /// The public key of the invite. The vault never gets its secret.
    pub invite_key: FixedBytes<32>,
    /// At least one byte. Whoever writes one keeps to that too: this type does not check it.
    // SCR-101, point 6.
    #[serde(deserialize_with = "not_empty")]
    pub login: String,
    pub role: AccountRole,
    pub quota_bytes: UnsignedInt,
    pub outbound_per_day: UnsignedInt,
    /// Seconds.
    // SCR-101, point 5: at least 1.
    pub expires_in: Between<1, 86_400>,
}

/// The answer to `Invite/set`. Every member is there, empty when there is nothing to say.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct InviteSetAnswer {
    pub account_id: Install,
    pub created: BTreeMap<CreationId, InviteCreated>,
    pub not_created: BTreeMap<CreationId, SetError>,
    pub destroyed: Vec<AccountId>,
    pub not_destroyed: BTreeMap<AccountId, SetError>,
}

/// An invite that was made.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InviteCreated {
    /// That of the account.
    pub id: AccountId,
    /// Whole seconds since 1970-01-01 UTC.
    pub expires: UnsignedInt,
}

fn not_empty<'de, D: Deserializer<'de>>(input: D) -> Result<String, D::Error> {
    let text = String::deserialize(input)?;
    if text.is_empty() {
        return Err(D::Error::custom("an empty text"));
    }
    Ok(text)
}
