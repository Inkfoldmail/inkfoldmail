use serde::de::{Deserialize, Deserializer, Error};
use serde::{Serialize, Serializer};

/// The error names that spec B5.6 lists. The rest of the registry is not specified yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorName {
    InvalidArguments,
    TooLarge,
    OverQuota,
    StateMismatch,
    Forbidden,
    CannotCalculateChanges,
    DeviceRevoked,
}

impl ErrorName {
    const ALL: [Self; 7] = [
        Self::InvalidArguments,
        Self::TooLarge,
        Self::OverQuota,
        Self::StateMismatch,
        Self::Forbidden,
        Self::CannotCalculateChanges,
        Self::DeviceRevoked,
    ];

    const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidArguments => "invalidArguments",
            Self::TooLarge => "tooLarge",
            Self::OverQuota => "overQuota",
            Self::StateMismatch => "stateMismatch",
            Self::Forbidden => "forbidden",
            Self::CannotCalculateChanges => "cannotCalculateChanges",
            Self::DeviceRevoked => "urn:x-inkfoldmail:error:deviceRevoked",
        }
    }
}

impl Serialize for ErrorName {
    fn serialize<S: Serializer>(&self, output: S) -> Result<S::Ok, S::Error> {
        output.serialize_str(self.as_str())
    }
}

/// By hand, because a derived enum also takes `{"forbidden":null}` for `"forbidden"`.
impl<'de> Deserialize<'de> for ErrorName {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        let text = String::deserialize(input)?;
        let name = Self::ALL.into_iter().find(|name| name.as_str() == text);
        name.ok_or_else(|| D::Error::custom("not an error name"))
    }
}
