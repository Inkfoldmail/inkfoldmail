//! `Mailbox/get`, `/changes` and `/set` (SCR-061, section 2). `/changes` has the common forms only.

use std::collections::BTreeMap;

use serde::de::{Deserialize, Deserializer};
use serde::ser::{Serialize, Serializer};

use super::{Get, GetAnswerWithState, Given, SetError, closed_list, never_null};
use crate::{AccountId, Between, BytesBetween, CreationId, MailboxId, State};

closed_list! {
    /// What a mailbox is for. Each role at most once in an account.
    pub enum MailboxRole {
        Inbox = "inbox",
        Junk = "junk",
        Sent = "sent",
        Drafts = "drafts",
        Trash = "trash",
        Archive = "archive",
    }
}

closed_list! {
    /// The members of a [`MailboxObject`].
    pub enum MailboxProperty {
        Id = "id",
        Role = "role",
        EncName = "encName",
        ParentId = "parentId",
        Sort = "sort",
    }
}

/// The encrypted name of a mailbox. No text says yet how it is made (O-10).
pub type EncName = BytesBetween<1, 1024>;

/// The place of a mailbox among its siblings, from 0 to 2^31 − 1. Lower comes first.
pub type MailboxSort = Between<0, 2_147_483_647>;

/// The arguments of `Mailbox/get`.
pub type MailboxGet = Get<Option<Vec<MailboxId>>, MailboxProperty>;

/// The answer to `Mailbox/get`.
pub type MailboxGetAnswer = GetAnswerWithState<MailboxObject, MailboxId>;

/// A mailbox in an answer. A member that was not asked for is left out; in [`MailboxSetAnswer::created`],
/// one that the client set itself.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct MailboxObject {
    pub id: MailboxId,
    #[serde(default, skip_serializing_if = "Given::is_absent")]
    pub role: Given<MailboxRole>,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub enc_name: Option<EncName>,
    #[serde(default, skip_serializing_if = "Given::is_absent")]
    pub parent_id: Given<MailboxId>,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub sort: Option<MailboxSort>,
}

/// The arguments of `Mailbox/set`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct MailboxSet {
    pub account_id: AccountId,
    #[serde(default, skip_serializing_if = "Given::is_absent")]
    pub if_in_state: Given<State>,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub create: Option<BTreeMap<CreationId, MailboxCreate>>,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub update: Option<BTreeMap<MailboxId, MailboxPatch>>,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub destroy: Option<Vec<MailboxId>>,
}

/// A new mailbox. Left out: `role` and `parentId` are `null`, `sort` is 0.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct MailboxCreate {
    #[serde(default, skip_serializing_if = "Given::is_absent")]
    pub role: Given<MailboxRole>,
    pub enc_name: EncName,
    #[serde(default, skip_serializing_if = "Given::is_absent")]
    pub parent_id: Given<MailboxId>,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub sort: Option<MailboxSort>,
}

/// What changes in a mailbox. The role never does.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct MailboxPatch {
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub enc_name: Option<EncName>,
    #[serde(default, skip_serializing_if = "Given::is_absent")]
    pub parent_id: Given<MailboxId>,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub sort: Option<MailboxSort>,
}

/// The answer to `Mailbox/set`. Every member is there, empty when there is nothing to say.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct MailboxSetAnswer {
    pub account_id: AccountId,
    pub old_state: State,
    pub new_state: State,
    pub created: BTreeMap<CreationId, MailboxObject>,
    pub not_created: BTreeMap<CreationId, SetError>,
    pub updated: BTreeMap<MailboxId, Updated>,
    pub not_updated: BTreeMap<MailboxId, SetError>,
    pub destroyed: Vec<MailboxId>,
    pub not_destroyed: BTreeMap<MailboxId, SetError>,
}

/// The value in the `updated` of every `/set`: `null`, because the vault changes nothing that the client did
/// not ask for.
///
/// `repr` makes it one byte: clippy refuses a map whose values have no size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Updated {
    AsAsked,
}

impl<'de> Deserialize<'de> for Updated {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        <()>::deserialize(input).map(|()| Self::AsAsked)
    }
}

impl Serialize for Updated {
    fn serialize<S: Serializer>(&self, output: S) -> Result<S::Ok, S::Error> {
        output.serialize_unit()
    }
}
