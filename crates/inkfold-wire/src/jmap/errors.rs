//! The errors of a whole call and of one entry of a `/set` (SCR-060, decision 3; SCR-061, 1.8 and section 7).
//! Two lists, so that a handler cannot answer a whole call with `mailboxHasChild`. None has a `description`,
//! so no input comes back in one (INV-7).

use core::fmt;

use serde::{Deserialize, Serialize};

use super::{closed_list, never_null};
use crate::{Error, SubmissionId};

closed_list! {
    /// Why a whole call failed.
    pub enum MethodErrorType {
        UnknownMethod = "unknownMethod",
        RequestTooLarge = "requestTooLarge",
        InvalidArguments = "invalidArguments",
        StateMismatch = "stateMismatch",
        CannotCalculateChanges = "cannotCalculateChanges",
        Forbidden = "forbidden",
        RateLimit = "rateLimit",
        ServerFail = "serverFail",
        ServerUnavailable = "serverUnavailable",
    }
}

/// The answer to a call that failed: `{"type":"forbidden"}`. Its name in the response is `error`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MethodError {
    #[serde(rename = "type")]
    pub kind: MethodErrorType,
}

closed_list! {
    /// Why one entry of a `/set` failed, where the name says all.
    pub enum SetErrorName {
        Forbidden = "forbidden",
        OverQuota = "overQuota",
        NotFound = "notFound",
        WillDestroy = "willDestroy",
        MailboxHasChild = "mailboxHasChild",
        MailboxHasEmail = "mailboxHasEmail",
        CannotUnsend = "cannotUnsend",
        BlobNotFound = "blobNotFound",
    }
}

/// Why one entry of a `/set` failed.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Parts", into = "Parts")]
pub enum SetError {
    /// `{"type":"notFound"}`
    Only(SetErrorName),
    /// `{"type":"invalidProperties","properties":["parentId"]}`. Whoever writes one gives the names of
    /// our own members and never a text of the input (INV-7).
    InvalidProperties { properties: Vec<String> },
    /// `{"type":"alreadyExists","existingId":"…"}`
    AlreadyExists { existing_id: SubmissionId },
}

/// Without the `properties`: in an error that was read they are text of the input (INV-7).
impl fmt::Debug for SetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Only(name) => name.fmt(f),
            Self::InvalidProperties { .. } => f.write_str("InvalidProperties"),
            Self::AlreadyExists { .. } => f.write_str("AlreadyExists"),
        }
    }
}

/// A set error in JSON.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Parts {
    #[serde(rename = "type")]
    kind: String,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    properties: Option<Vec<String>>,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    existing_id: Option<SubmissionId>,
}

const INVALID_PROPERTIES: &str = "invalidProperties";
const ALREADY_EXISTS: &str = "alreadyExists";

impl From<SetError> for Parts {
    fn from(error: SetError) -> Self {
        let (kind, properties, existing_id) = match error {
            SetError::Only(name) => (name.as_str(), None, None),
            SetError::InvalidProperties { properties } => {
                (INVALID_PROPERTIES, Some(properties), None)
            }
            SetError::AlreadyExists { existing_id } => (ALREADY_EXISTS, None, Some(existing_id)),
        };
        Self {
            kind: kind.to_owned(),
            properties,
            existing_id,
        }
    }
}

impl TryFrom<Parts> for SetError {
    type Error = Error;

    fn try_from(parts: Parts) -> Result<Self, Error> {
        match (parts.kind.as_str(), parts.properties, parts.existing_id) {
            (INVALID_PROPERTIES, Some(properties), None) => {
                Ok(Self::InvalidProperties { properties })
            }
            (ALREADY_EXISTS, None, Some(existing_id)) => Ok(Self::AlreadyExists { existing_id }),
            (name, None, None) => SetErrorName::from_name(name)
                .map(Self::Only)
                .ok_or(Error::WrongShape),
            _ => Err(Error::WrongShape),
        }
    }
}
