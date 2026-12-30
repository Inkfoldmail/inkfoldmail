//! The arguments and answers of `/get` and `/changes` (SCR-061, 1.3 and 1.4). Those of `/set` are written
//! out for each method, because each knows other arguments.

use serde::{Deserialize, Serialize};

use super::Given;
use crate::{AccountId, Between, State};

/// The arguments of a `/get`. `L` is `Vec<Id>`, or `Option<Vec<Id>>` for a type that allows `null`. `P` is a
/// name of a property. `A` is [`Install`](crate::Install) in the administration, and never an `Option`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    deny_unknown_fields,
    rename_all = "camelCase",
    bound(deserialize = "L: Deserialize<'de>, P: Deserialize<'de>, A: Deserialize<'de>")
)]
pub struct Get<L, P, A = AccountId> {
    pub account_id: A,
    /// Never left out. The attribute keeps a missing list from being read as `null` when `L` is an `Option`.
    #[serde(deserialize_with = "L::deserialize")]
    pub ids: L,
    #[serde(default, skip_serializing_if = "Given::is_absent")]
    pub properties: Given<Vec<P>>,
}

/// The answer to the `/get` of a type without a state. `A` as in [`Get`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct GetAnswer<O, Id, A = AccountId> {
    pub account_id: A,
    pub list: Vec<O>,
    pub not_found: Vec<Id>,
}

/// The answer to the `/get` of a type with a state: `Mailbox` and `EncryptedEmail`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct GetAnswerWithState<O, Id> {
    pub account_id: AccountId,
    pub state: State,
    pub list: Vec<O>,
    pub not_found: Vec<Id>,
}

/// The arguments of a `/changes`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ChangesArgs {
    pub account_id: AccountId,
    pub since_state: State,
    /// 1 to 2^53 − 1.
    #[serde(default, skip_serializing_if = "Given::is_absent")]
    pub max_changes: Given<Between<1, 9_007_199_254_740_991>>,
}

/// The answer to a `/changes`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Changes<Id> {
    pub account_id: AccountId,
    pub old_state: State,
    pub new_state: State,
    pub has_more_changes: bool,
    pub created: Vec<Id>,
    pub updated: Vec<Id>,
    pub destroyed: Vec<Id>,
}
