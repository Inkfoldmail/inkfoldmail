//! The kinds of field that `serde` has no word for (SCR-061, 1.2).

use serde::de::{Deserialize, Deserializer, Error as _};
use serde::ser::{Error as _, Serialize, Serializer};

/// A field that may be left out and may be `null`, which are not the same.
///
/// The field carries `#[serde(default, skip_serializing_if = "Given::is_absent")]`. Without `default`, `serde`
/// takes a missing field for `null`. Without the other, writing an absent value fails.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Given<T> {
    #[default]
    Absent,
    Null,
    Value(T),
}

impl<T> Given<T> {
    #[must_use]
    pub const fn is_absent(&self) -> bool {
        matches!(self, Self::Absent)
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Given<T> {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        Ok(Option::deserialize(input)?.map_or(Self::Null, Self::Value))
    }
}

impl<T: Serialize> Serialize for Given<T> {
    fn serialize<S: Serializer>(&self, output: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Absent => Err(S::Error::custom("an absent field is left out")),
            Self::Null => output.serialize_none(),
            Self::Value(value) => value.serialize(output),
        }
    }
}

/// Reads a field that may be left out and may not be `null`:
/// `#[serde(default, deserialize_with = "never_null", skip_serializing_if = "Option::is_none")]`.
///
/// # Errors
///
/// Those of the reader of `T`.
pub fn never_null<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    input: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(input).map(Some)
}

/// The value in a map that is a set, such as `{"$seen":true}`. `false` is refused.
///
/// `repr` makes it one byte: clippy refuses a map whose values have no size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum True {
    Yes,
}

impl<'de> Deserialize<'de> for True {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        if !bool::deserialize(input)? {
            return Err(D::Error::custom("not true"));
        }
        Ok(Self::Yes)
    }
}

impl Serialize for True {
    fn serialize<S: Serializer>(&self, output: S) -> Result<S::Ok, S::Error> {
        output.serialize_bool(true)
    }
}
