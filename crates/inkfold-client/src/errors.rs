//! The errors of a call and of one entry of a `/set`, as a client reads them: unknown members are passed over, and
//! an unknown name is `serverFail` (SCR-060, decision 3; `docs/api/ui-endpoints.md`, 8). The names of an HTTP
//! refusal are read by the exchange ([`Name`](crate::Name)).

use inkfold_wire::{MethodErrorType, SetError, SetErrorName, SubmissionId};
use serde::de::value::Error as TextError;
use serde::de::{IgnoredAny, IntoDeserializer};
use serde::{Deserialize, Deserializer};

/// The server broke the protocol: an answer that cannot be read, or a call id that is missing, doubled or not asked
/// for. It carries no text of the answer (INV-7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fault;

/// Why one entry of a `/set` failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EntryError {
    Known(SetError),
    /// A name that this version does not know, or a known one without what belongs to it.
    ServerFail,
}

/// Under an unknown name a member may have any form, and must not fault the whole answer.
#[derive(Deserialize)]
#[serde(untagged)]
enum Maybe<T> {
    Is(T),
    Other(IgnoredAny),
}

impl<'de> Deserialize<'de> for EntryError {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Seen {
            #[serde(rename = "type")]
            kind: String,
            properties: Option<Maybe<Vec<String>>>,
            existing_id: Option<Maybe<SubmissionId>>,
        }
        let seen = Seen::deserialize(input)?;
        let known = match seen.kind.as_str() {
            "invalidProperties" => match seen.properties {
                Some(Maybe::Is(properties)) => Some(SetError::InvalidProperties { properties }),
                _ => None,
            },
            "alreadyExists" => match seen.existing_id {
                Some(Maybe::Is(existing_id)) => Some(SetError::AlreadyExists { existing_id }),
                _ => None,
            },
            name => SetErrorName::deserialize(name.into_deserializer())
                .map(SetError::Only)
                .map_err(|_: TextError| ())
                .ok(),
        };
        Ok(known.map_or(Self::ServerFail, Self::Known))
    }
}

/// The error of a whole call.
pub(crate) fn method_error(kind: &str) -> MethodErrorType {
    let known: Result<_, TextError> = MethodErrorType::deserialize(kind.into_deserializer());
    known.unwrap_or(MethodErrorType::ServerFail)
}
