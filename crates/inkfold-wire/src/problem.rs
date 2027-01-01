//! The body of a refused request, `application/problem+json` (SCR-060, decision 3; RFC 7807; the
//! names of joining: SCR-070, decision 6, and SCR-071, decision 3). It has no
//! `detail`, so no input comes back in one (INV-7).

use serde::{Deserialize, Serialize};

use crate::{Between, Error, never_null};

/// Why a whole request was refused, where the name says all.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProblemName {
    UnknownCapability,
    NotJson,
    NotRequest,
    NotFound,
    Forbidden,
    OverQuota,
    RateLimit,
    ServerFail,
    ServerUnavailable,
    DeviceRevoked,
    AccountSuspended,
    LoginFailed,
    PasswordLoginNeeded,
    InviteUsed,
    LinkUsed,
    DeviceExists,
    TooManyDevices,
    EdgeUnreachable,
    StateMismatch,
}

/// Which limit the request is above. All but the last stand in the [`Session`](crate::Session).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum LimitName {
    MaxSizeRequest,
    MaxCallsInRequest,
    MaxConcurrentRequests,
    MaxSizeUpload,
    MaxConcurrentUpload,
    /// The open links of an account. The Session does not show it (SCR-101, point 9).
    MaxLinks,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProblemKind {
    /// `{"type":"urn:ietf:params:jmap:error:notRequest","status":400}`
    Only(ProblemName),
    /// `{"type":"urn:ietf:params:jmap:error:limit","status":400,"limit":"maxCallsInRequest"}`
    Limit(LimitName),
}

/// The body of a refused request. The caller gives the status, the same as in the head of the answer.
///
/// It refuses unknown members and names, so it is no reader for a client, which has to ignore unknown members and
/// take an unknown name for `serverFail` (RFC 7807, section 3.2; SCR-060, decision 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Parts", into = "Parts")]
pub struct Problem {
    pub kind: ProblemKind,
    pub status: Between<400, 599>,
}

const LIMIT: &str = "urn:ietf:params:jmap:error:limit";

impl ProblemName {
    const ALL: [Self; 19] = [
        Self::UnknownCapability,
        Self::NotJson,
        Self::NotRequest,
        Self::NotFound,
        Self::Forbidden,
        Self::OverQuota,
        Self::RateLimit,
        Self::ServerFail,
        Self::ServerUnavailable,
        Self::DeviceRevoked,
        Self::AccountSuspended,
        Self::LoginFailed,
        Self::PasswordLoginNeeded,
        Self::InviteUsed,
        Self::LinkUsed,
        Self::DeviceExists,
        Self::TooManyDevices,
        Self::EdgeUnreachable,
        Self::StateMismatch,
    ];

    const fn as_str(self) -> &'static str {
        match self {
            Self::UnknownCapability => "urn:ietf:params:jmap:error:unknownCapability",
            Self::NotJson => "urn:ietf:params:jmap:error:notJSON",
            Self::NotRequest => "urn:ietf:params:jmap:error:notRequest",
            Self::NotFound => "urn:ietf:params:jmap:error:notFound",
            Self::Forbidden => "urn:ietf:params:jmap:error:forbidden",
            Self::OverQuota => "urn:ietf:params:jmap:error:overQuota",
            Self::RateLimit => "urn:ietf:params:jmap:error:rateLimit",
            Self::ServerFail => "urn:ietf:params:jmap:error:serverFail",
            Self::ServerUnavailable => "urn:ietf:params:jmap:error:serverUnavailable",
            Self::DeviceRevoked => "urn:x-inkfoldmail:error:deviceRevoked",
            Self::AccountSuspended => "urn:x-inkfoldmail:error:accountSuspended",
            Self::LoginFailed => "urn:x-inkfoldmail:error:loginFailed",
            Self::PasswordLoginNeeded => "urn:x-inkfoldmail:error:passwordLoginNeeded",
            Self::InviteUsed => "urn:x-inkfoldmail:error:inviteUsed",
            Self::LinkUsed => "urn:x-inkfoldmail:error:linkUsed",
            Self::DeviceExists => "urn:x-inkfoldmail:error:deviceExists",
            Self::TooManyDevices => "urn:x-inkfoldmail:error:tooManyDevices",
            Self::EdgeUnreachable => "urn:x-inkfoldmail:error:edgeUnreachable",
            Self::StateMismatch => "urn:ietf:params:jmap:error:stateMismatch",
        }
    }
}

impl LimitName {
    const ALL: [Self; 6] = [
        Self::MaxSizeRequest,
        Self::MaxCallsInRequest,
        Self::MaxConcurrentRequests,
        Self::MaxSizeUpload,
        Self::MaxConcurrentUpload,
        Self::MaxLinks,
    ];

    const fn as_str(self) -> &'static str {
        match self {
            Self::MaxSizeRequest => "maxSizeRequest",
            Self::MaxCallsInRequest => "maxCallsInRequest",
            Self::MaxConcurrentRequests => "maxConcurrentRequests",
            Self::MaxSizeUpload => "maxSizeUpload",
            Self::MaxConcurrentUpload => "maxConcurrentUpload",
            Self::MaxLinks => "maxLinks",
        }
    }
}

/// A problem in JSON. The names are plain texts here, so the enums need no reader of their own.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Parts {
    #[serde(rename = "type")]
    kind: String,
    status: Between<400, 599>,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    limit: Option<String>,
}

impl From<Problem> for Parts {
    fn from(problem: Problem) -> Self {
        let (kind, limit) = match problem.kind {
            ProblemKind::Only(name) => (name.as_str(), None),
            ProblemKind::Limit(limit) => (LIMIT, Some(limit.as_str().to_owned())),
        };
        Self {
            kind: kind.to_owned(),
            status: problem.status,
            limit,
        }
    }
}

impl TryFrom<Parts> for Problem {
    type Error = Error;

    fn try_from(parts: Parts) -> Result<Self, Error> {
        let kind = match (parts.kind.as_str(), parts.limit) {
            (LIMIT, Some(text)) => {
                let mut limits = LimitName::ALL.into_iter();
                let limit = limits.find(|limit| limit.as_str() == text);
                limit.map(ProblemKind::Limit)
            }
            (text, None) => {
                let mut names = ProblemName::ALL.into_iter();
                let name = names.find(|name| name.as_str() == text);
                name.map(ProblemKind::Only)
            }
            _ => None,
        };
        Ok(Self {
            kind: kind.ok_or(Error::WrongShape)?,
            status: parts.status,
        })
    }
}
