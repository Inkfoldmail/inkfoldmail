//! `Thread/get` (SCR-061, section 4).

use serde::{Deserialize, Serialize};

use super::{Get, GetAnswer, closed_list, never_null};
use crate::{EmailId, FixedBytes};

closed_list! {
    /// The members of a [`ThreadObject`].
    pub enum ThreadProperty {
        Id = "id",
        EmailIds = "emailIds",
    }
}

/// The id of a thread: the `threadHint` that its messages share.
pub type ThreadId = FixedBytes<32>;

/// The arguments of `Thread/get`.
pub type ThreadGet = Get<Vec<ThreadId>, ThreadProperty>;

/// The answer to `Thread/get`.
pub type ThreadGetAnswer = GetAnswer<ThreadObject, ThreadId>;

/// The messages with one `threadHint`. `emailIds` is left out if it was not asked for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ThreadObject {
    pub id: ThreadId,
    /// The oldest first; of more than 1,024 the newest 1,024.
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub email_ids: Option<Vec<EmailId>>,
}
