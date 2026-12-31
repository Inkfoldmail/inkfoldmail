//! `EncryptedEmail/get`, `/query`, `/changes` and `/set` (SCR-061, section 3). `/changes` has the common forms
//! only. There is no `create` and no `import`: the vault stores no mail that a client sealed.

use core::fmt;
use std::collections::BTreeMap;

use serde::de::{Deserialize, Deserializer, Error as _, MapAccess, Visitor};
use serde::ser::{Serialize, SerializeMap, Serializer};

use super::{Get, GetAnswerWithState, Given, SetError, True, Updated, closed_list, never_null};
use crate::text::TextForm;
use crate::{
    AccountId, Between, BlobId, Bytes, EmailId, FixedBytes, MailboxId, State, UnsignedInt,
};

closed_list! {
    /// The marks of a message that the vault can read. There is no free text: a label is a mailbox, whose name
    /// is encrypted.
    pub enum Keyword {
        Seen = "$seen",
        Flagged = "$flagged",
        Answered = "$answered",
        Forwarded = "$forwarded",
        Draft = "$draft",
    }
}

closed_list! {
    /// The members of an [`EmailObject`].
    pub enum EmailProperty {
        Id = "id",
        BlobId = "blobId",
        Pkesk = "pkesk",
        Envelope = "envelope",
        Routing = "routing",
        EdgeSig = "edgeSig",
        SealEpoch = "sealEpoch",
        MailboxIds = "mailboxIds",
        Keywords = "keywords",
        ReceivedHour = "receivedHour",
        SizeBucket = "sizeBucket",
        ThreadHint = "threadHint",
    }
}

/// The arguments of `EncryptedEmail/get`.
pub type EmailGet = Get<Vec<EmailId>, EmailProperty>;

/// The answer to `EncryptedEmail/get`.
pub type EmailGetAnswer = GetAnswerWithState<EmailObject, EmailId>;

/// A message in an answer. A member that was not asked for is left out. A message without `pkesk` is not
/// served, so `pkesk` is never `null`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct EmailObject {
    pub id: EmailId,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub blob_id: Option<BlobId>,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub pkesk: Option<Bytes>,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub envelope: Option<Bytes>,
    /// The stored bytes of the [`RoutingRecord`](crate::RoutingRecord). A client opens the envelope with
    /// these and never builds them.
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub routing: Option<FixedBytes<39>>,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub edge_sig: Option<FixedBytes<64>>,
    /// Which key of the edge made `edgeSig`.
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub seal_epoch: Option<u32>,
    /// Never empty: an empty map is not read.
    #[serde(
        default,
        deserialize_with = "at_least_one",
        skip_serializing_if = "Option::is_none"
    )]
    pub mailbox_ids: Option<BTreeMap<MailboxId, True>>,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub keywords: Option<BTreeMap<Keyword, True>>,
    /// Whole hours since 1970-01-01 UTC.
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub received_hour: Option<UnsignedInt>,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub size_bucket: Option<Between<0, 7>>,
    #[serde(default, skip_serializing_if = "Given::is_absent")]
    pub thread_hint: Given<FixedBytes<32>>,
}

fn at_least_one<'de, D: Deserializer<'de>>(
    input: D,
) -> Result<Option<BTreeMap<MailboxId, True>>, D::Error> {
    let mailboxes = BTreeMap::deserialize(input)?;
    if mailboxes.is_empty() {
        return Err(D::Error::custom("a message is in at least one mailbox"));
    }
    Ok(Some(mailboxes))
}

/// The arguments of `EncryptedEmail/query`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct EmailQuery {
    pub account_id: AccountId,
    #[serde(default, skip_serializing_if = "Given::is_absent")]
    pub filter: Given<EmailFilter>,
    /// Without one: the newest first.
    #[serde(default, skip_serializing_if = "Given::is_absent")]
    pub sort: Given<[EmailSort; 1]>,
    /// Left out, it is 0.
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub position: Option<UnsignedInt>,
    /// Any number is read. Whoever answers uses 256 without one and for a larger one, and then says so in
    /// [`EmailQueryAnswer::limit`].
    #[serde(default, skip_serializing_if = "Given::is_absent")]
    pub limit: Given<UnsignedInt>,
    /// Left out, it is false.
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub calculate_total: Option<bool>,
}

/// Which messages: those for which every member holds, so `{}` is all of them.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct EmailFilter {
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub in_mailbox: Option<MailboxId>,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub has_keyword: Option<Keyword>,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub not_keyword: Option<Keyword>,
    /// `receivedHour` is this one or a later one.
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub after_hour: Option<UnsignedInt>,
    /// `receivedHour` is an earlier one.
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub before_hour: Option<UnsignedInt>,
}

/// The order of the messages. Those of one hour follow their ids in the same direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct EmailSort {
    pub property: EmailSortProperty,
    pub is_ascending: bool,
}

closed_list! {
    /// What messages can be sorted by.
    pub enum EmailSortProperty {
        ReceivedHour = "receivedHour",
    }
}

/// The answer to `EncryptedEmail/query`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct EmailQueryAnswer {
    pub account_id: AccountId,
    /// The state of `EncryptedEmail`.
    pub query_state: State,
    pub can_calculate_changes: False,
    pub position: UnsignedInt,
    pub ids: Vec<EmailId>,
    /// There if `calculateTotal` was true.
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub total: Option<UnsignedInt>,
    /// There if the call had no `limit`, or a larger one than this.
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub limit: Option<UnsignedInt>,
}

/// The `canCalculateChanges` of a query: always `false`, and `true` is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum False {
    No,
}

impl<'de> Deserialize<'de> for False {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        if bool::deserialize(input)? {
            return Err(D::Error::custom("not false"));
        }
        Ok(Self::No)
    }
}

impl Serialize for False {
    fn serialize<S: Serializer>(&self, output: S) -> Result<S::Ok, S::Error> {
        output.serialize_bool(false)
    }
}

/// The arguments of `EncryptedEmail/set`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct EmailSet {
    pub account_id: AccountId,
    #[serde(default, skip_serializing_if = "Given::is_absent")]
    pub if_in_state: Given<State>,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub update: Option<BTreeMap<EmailId, EmailPatch>>,
    /// Each one is to be destroyed for good (SCR-006, the part on shredding; SCR-061, 3.4). The method is card T19b1.
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub destroy: Option<Vec<EmailId>>,
}

/// What changes in a message: `{"keywords/$seen":true,"mailboxIds/m1":null,"threadHint":null}`. In the maps
/// `Some` sets the entry and `None` takes it away. An entry that is not named stays as it is, so two devices do
/// not undo each other.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmailPatch {
    pub keywords: BTreeMap<Keyword, Option<True>>,
    pub mailbox_ids: BTreeMap<MailboxId, Option<True>>,
    pub thread_hint: Given<FixedBytes<32>>,
}

const KEYWORDS: &str = "keywords/";
const MAILBOX_IDS: &str = "mailboxIds/";
const THREAD_HINT: &str = "threadHint";

impl Serialize for EmailPatch {
    fn serialize<S: Serializer>(&self, output: S) -> Result<S::Ok, S::Error> {
        let mut patch = output.serialize_map(None)?;
        for (keyword, value) in &self.keywords {
            patch.serialize_entry(&format!("{KEYWORDS}{}", keyword.as_str()), value)?;
        }
        for (mailbox, value) in &self.mailbox_ids {
            patch.serialize_entry(&format!("{MAILBOX_IDS}{}", mailbox.text()), value)?;
        }
        if !self.thread_hint.is_absent() {
            patch.serialize_entry(THREAD_HINT, &self.thread_hint)?;
        }
        patch.end()
    }
}

impl<'de> Deserialize<'de> for EmailPatch {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        input.deserialize_map(PatchReader)
    }
}

/// Reads the key first, then the type that it names. It has no `visit_seq`, so an array is an error.
struct PatchReader;

impl<'de> Visitor<'de> for PatchReader {
    type Value = EmailPatch;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a patch of a message")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut input: A) -> Result<EmailPatch, A::Error> {
        let mut patch = EmailPatch {
            keywords: BTreeMap::new(),
            mailbox_ids: BTreeMap::new(),
            thread_hint: Given::Absent,
        };
        // Texts of their own: the key is a text of the input (INV-7).
        let unknown = || A::Error::custom("not a key of the patch");
        while let Some(key) = input.next_key::<String>()? {
            let twice = if let Some(name) = key.strip_prefix(KEYWORDS) {
                let keyword = Keyword::from_name(name).ok_or_else(unknown)?;
                let value = input.next_value()?;
                patch.keywords.insert(keyword, value).is_some()
            } else if let Some(id) = key.strip_prefix(MAILBOX_IDS) {
                let mailbox = MailboxId::parse(id).ok_or_else(unknown)?;
                let value = input.next_value()?;
                patch.mailbox_ids.insert(mailbox, value).is_some()
            } else if key == THREAD_HINT {
                let before = core::mem::replace(&mut patch.thread_hint, input.next_value()?);
                !before.is_absent()
            } else {
                return Err(unknown());
            };
            if twice {
                return Err(A::Error::custom("a key given twice"));
            }
        }
        Ok(patch)
    }
}

/// The answer to `EncryptedEmail/set`. Every member is there, empty when there is nothing to say.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct EmailSetAnswer {
    pub account_id: AccountId,
    pub old_state: State,
    pub new_state: State,
    pub updated: BTreeMap<EmailId, Updated>,
    pub not_updated: BTreeMap<EmailId, SetError>,
    pub destroyed: Vec<EmailId>,
    pub not_destroyed: BTreeMap<EmailId, SetError>,
}
