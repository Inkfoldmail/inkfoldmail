//! The errors of a call and of one entry of a `/set`, as a client reads them: unknown members are passed over, and
//! an unknown name is `serverFail` (SCR-060, decision 3; `docs/api/ui-endpoints.md`, 8). The names of an HTTP
//! refusal are read by the exchange ([`Name`](crate::Name)).

use inkfold_wire::{MethodErrorType, SetError, SetErrorName, SubmissionId};
use serde::de::IntoDeserializer;
use serde::de::value::Error as TextError;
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

impl<'de> Deserialize<'de> for EntryError {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Seen {
            #[serde(rename = "type")]
            kind: String,
            properties: Option<Vec<String>>,
            existing_id: Option<SubmissionId>,
        }
        let seen = Seen::deserialize(input)?;
        let known = match seen.kind.as_str() {
            "invalidProperties" => seen
                .properties
                .map(|properties| SetError::InvalidProperties { properties }),
            "alreadyExists" => seen
                .existing_id
                .map(|existing_id| SetError::AlreadyExists { existing_id }),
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
