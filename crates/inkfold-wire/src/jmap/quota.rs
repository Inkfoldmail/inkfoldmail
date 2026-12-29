//! `Quota/get` (SCR-061, section 8).

use serde::{Deserialize, Serialize};

use super::{Get, GetAnswer, closed_list, never_null};
use crate::{AnyId, Singleton, UnsignedInt};

closed_list! {
    /// The members of a [`QuotaObject`].
    pub enum QuotaProperty {
        Id = "id",
        Used = "used",
        HardLimit = "hardLimit",
    }
}

/// The arguments of `Quota/get`. Another id than `singleton` is `notFound`.
pub type QuotaGet = Get<Option<Vec<AnyId>>, QuotaProperty>;

/// The answer to `Quota/get`.
pub type QuotaGetAnswer = GetAnswer<QuotaObject, AnyId>;

/// The storage of an account, in bytes as they are charged: with the padding, so more than the sizes of the
/// messages. A member that was not asked for is left out.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct QuotaObject {
    pub id: Singleton,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub used: Option<UnsignedInt>,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub hard_limit: Option<UnsignedInt>,
}
