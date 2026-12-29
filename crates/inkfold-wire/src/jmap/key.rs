//! `Key/get` with its one member of Part 1 (SCR-061, section 5, "The submission key"). T02d1 adds the others.

use serde::{Deserialize, Serialize};

use super::{Get, GetAnswer, Given, closed_list};
use crate::{AnyId, BytesBetween, Singleton};

closed_list! {
    /// The members of a [`KeyObject`].
    pub enum KeyProperty {
        Id = "id",
        SubmissionKey = "submissionKey",
    }
}

/// The arguments of `Key/get`. Another id than `singleton` is `notFound`.
pub type KeyGet = Get<Option<Vec<AnyId>>, KeyProperty>;

/// The answer to `Key/get`.
pub type KeyGetAnswer = GetAnswer<KeyObject, AnyId>;

/// The keys of an account. A member that was not asked for is left out.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct KeyObject {
    pub id: Singleton,
    /// The `signed` bytes of the newest `SubmissionKey` frame (SCR-036), or `null` if the vault has none. The
    /// client checks the signature with the key of the edge that it has pinned.
    #[serde(default, skip_serializing_if = "Given::is_absent")]
    pub submission_key: Given<BytesBetween<1, 1_048_572>>,
}
