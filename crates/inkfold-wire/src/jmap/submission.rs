//! `EmailSubmission/get` and `/set` (SCR-061, section 5).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{Get, GetAnswer, Given, SetError, Updated, closed_list, never_null};
use crate::{AccountId, Between, BlobId, CreationId, FixedBytes, SubmissionId, UnsignedInt};

closed_list! {
    /// Where a submission stands. **One that stays `sending` may have been sent:** nobody may say that it was not.
    /// `Unknown`: the vault cannot tell whether the message went out (SCR-005, C1).
    pub enum SubmissionState {
        Held = "held",
        Queued = "queued",
        Sending = "sending",
        Delivered = "delivered",
        Failed = "failed",
        Canceled = "canceled",
        Unknown = "unknown",
    }
}

closed_list! {
    /// Why a submission is `failed`. `KeyExpired`: no edge ever had it, so sealing and sending it again is safe.
    /// `Refused`: the edge refused it in a check. `Undelivered`: at least one recipient did not get it, and
    /// others may have.
    pub enum SubmissionFailure {
        KeyExpired = "keyExpired",
        Refused = "refused",
        Undelivered = "undelivered",
    }
}

closed_list! {
    /// The members of a [`SubmissionObject`]. `blobId` and `keyId` are none: they are never returned.
    pub enum SubmissionProperty {
        Id = "id",
        RecipientCount = "recipientCount",
        HoldUntil = "holdUntil",
        State = "state",
        Failure = "failure",
        Updated = "updated",
    }
}

/// How many recipients a submission has (spec B5.4).
pub type RecipientCount = Between<1, 100>;

/// The arguments of `EmailSubmission/get`.
pub type SubmissionGet = Get<Option<Vec<SubmissionId>>, SubmissionProperty>;

/// The answer to `EmailSubmission/get`.
pub type SubmissionGetAnswer = GetAnswer<SubmissionObject, SubmissionId>;

/// A submission in an answer. A member that was not asked for is left out; in
/// [`SubmissionSetAnswer::created`], one that the client set itself.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SubmissionObject {
    pub id: SubmissionId,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub recipient_count: Option<RecipientCount>,
    #[serde(default, skip_serializing_if = "Given::is_absent")]
    pub hold_until: Given<UnsignedInt>,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub state: Option<SubmissionState>,
    /// `null` unless `state` is `failed`. The type does not check that.
    #[serde(default, skip_serializing_if = "Given::is_absent")]
    pub failure: Given<SubmissionFailure>,
    /// When `state` last changed, in whole seconds since 1970-01-01 UTC.
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub updated: Option<UnsignedInt>,
}

/// The arguments of `EmailSubmission/set`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SubmissionSet {
    pub account_id: AccountId,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub create: Option<BTreeMap<CreationId, SubmissionCreate>>,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub update: Option<BTreeMap<SubmissionId, SubmissionPatch>>,
}

/// A new submission. What the sealed blob says is the edge's to check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SubmissionCreate {
    /// The client's, because the same id is inside the signed body.
    pub id: SubmissionId,
    /// An upload of this account.
    pub blob_id: BlobId,
    /// The SHA-256 of the submission public key.
    pub key_id: FixedBytes<32>,
    pub recipient_count: RecipientCount,
    /// Whole seconds since 1970-01-01 UTC. Left out, `null` or past: no hold.
    #[serde(default, skip_serializing_if = "Given::is_absent")]
    pub hold_until: Given<UnsignedInt>,
}

/// The only patch: `{"state":"canceled"}`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmissionPatch {
    pub state: Cancel,
}

closed_list! {
    /// The one state that a client can set.
    ///
    /// `repr` makes it one byte: clippy refuses a map whose values have no size.
    #[repr(u8)]
    pub enum Cancel {
        Canceled = "canceled",
    }
}

/// The answer to `EmailSubmission/set`. Every member is there, empty when there is nothing to say.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SubmissionSetAnswer {
    pub account_id: AccountId,
    pub created: BTreeMap<CreationId, SubmissionObject>,
    pub not_created: BTreeMap<CreationId, SetError>,
    pub updated: BTreeMap<SubmissionId, Updated>,
    pub not_updated: BTreeMap<SubmissionId, SetError>,
}
