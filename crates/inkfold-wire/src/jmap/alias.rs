//! `Alias/get` and `/set` (SCR-061, section 12).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{Get, GetAnswer, Given, SetError, Updated, closed_list, never_null};
use crate::{AccountId, BytesBetween, FixedBytes};

closed_list! {
    /// Whether mail to an alias is taken.
    pub enum AliasState {
        Active = "active",
        Killed = "killed",
    }
}

closed_list! {
    /// The one state that a client can set.
    pub enum Kill {
        Killed = "killed",
    }
}

closed_list! {
    /// The members of an [`AliasObject`].
    pub enum AliasProperty {
        Id = "id",
        State = "state",
        EncLabel = "encLabel",
    }
}

/// The id of an alias: an HMAC of its address. **It changes when the key of the directory does,** so a client
/// never stores one.
pub type AliasId = FixedBytes<32>;

/// The encrypted label of an alias, with the address in it: the vault cannot say which address this is. No text
/// says yet how it is made (O-10).
pub type EncLabel = BytesBetween<1, 1024>;

/// The arguments of `Alias/get`.
pub type AliasGet = Get<Option<Vec<AliasId>>, AliasProperty>;

/// The answer to `Alias/get`.
pub type AliasGetAnswer = GetAnswer<AliasObject, AliasId>;

/// An alias of an account. A member that was not asked for is left out.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AliasObject {
    pub id: AliasId,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub state: Option<AliasState>,
    #[serde(default, skip_serializing_if = "Given::is_absent")]
    pub enc_label: Given<EncLabel>,
}

/// The arguments of `Alias/set`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AliasSet {
    pub account_id: AccountId,
    pub update: BTreeMap<AliasId, AliasPatch>,
}

/// What changes in an alias. A killed one does not come back, and `null` takes the label away.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AliasPatch {
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub state: Option<Kill>,
    #[serde(default, skip_serializing_if = "Given::is_absent")]
    pub enc_label: Given<EncLabel>,
}

/// The answer to `Alias/set`. Every member is there, empty when there is nothing to say.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AliasSetAnswer {
    pub account_id: AccountId,
    pub updated: BTreeMap<AliasId, Updated>,
    pub not_updated: BTreeMap<AliasId, SetError>,
}
