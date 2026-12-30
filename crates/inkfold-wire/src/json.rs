use core::fmt;
use std::collections::BTreeSet;

use serde::Serialize;
use serde::de::{
    self, DeserializeOwned, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor,
};

use crate::objects::Objects;

/// What one or more calls of [`read`] may still use (INV-5). A call takes what it uses out of `bytes` and
/// `items`, so one budget can cover several calls. A call that fails still spends what it read, unless the
/// error is [`Error::BytesSpent`], which takes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    /// Bytes of input that may still be read.
    pub bytes: usize,
    /// Array elements and object members that may still be read, at all levels together.
    pub items: usize,
    /// Levels of arrays and objects inside each other: 0 allows a bare value only, `[]` needs 1. This number
    /// is not used up. `serde_json` stops by itself near 128 levels, so a greater number gains nothing: input
    /// that deep is then [`Error::Malformed`].
    pub depth: usize,
}

/// Why a call failed. None of them carries text from the input (INV-7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The input is longer than [`Budget::bytes`]. Nothing was parsed.
    BytesSpent,
    /// The input has more elements and members than [`Budget::items`].
    ItemsSpent,
    /// The input is nested deeper than [`Budget::depth`].
    DepthSpent,
    /// An object gives a key twice.
    DuplicateKey,
    /// The input is not exactly one JSON value in UTF-8, or it has a number that no `f64` can hold.
    Malformed,
    /// The input is JSON, but not of the type that was asked for: an unknown or missing field, a value of
    /// another type, an array for an object, or a number out of range.
    WrongShape,
    /// [`write()`] was given a value that JSON cannot hold.
    Unwritable,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BytesSpent => "the input is longer than the budget allows",
            Self::ItemsSpent => "the input has more items than the budget allows",
            Self::DepthSpent => "the input is nested deeper than the budget allows",
            Self::DuplicateKey => "an object in the input gives a key twice",
            Self::Malformed => "the input is not one JSON value",
            Self::WrongShape => "the input does not fit the expected type",
            Self::Unwritable => "the value cannot be written as JSON",
        })
    }
}

impl core::error::Error for Error {}

/// Reads one JSON value.
///
/// The bytes are read twice: once whatever `T` is, for the rules that `T` could skip, and then into `T`.
///
/// # Errors
///
/// Any [`Error`] but [`Error::Unwritable`].
pub fn read<T: DeserializeOwned>(bytes: &[u8], budget: &mut Budget) -> Result<T, Error> {
    Scan::run(bytes, budget)?;
    let mut input = serde_json::Deserializer::from_slice(bytes);
    let value = T::deserialize(Objects(&mut input)).map_err(|_| Error::WrongShape)?;
    // For a type whose reader left something unread.
    input.end().map_err(|_| Error::WrongShape)?;
    Ok(value)
}

/// Writes a value as JSON, without spaces. `serde_json` writes a float that is infinite or not a number as
/// `null`, so a wire type has no such field.
///
/// # Errors
///
/// [`Error::Unwritable`], for example for a map whose keys are not strings or numbers.
pub fn write<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, Error> {
    serde_json::to_vec(value).map_err(|_| Error::Unwritable)
}

/// Reads every value of the input and keeps none. It asks for each value by `deserialize_any`, never by
/// `IgnoredAny`: `serde_json` checks neither UTF-8 nor surrogates in what it skips.
struct Scan<'b> {
    budget: &'b mut Budget,
    /// Arrays and objects that are open.
    open: usize,
    /// Why the scan itself stopped. An error of `serde_json` may quote the input, so its text is no way to
    /// tell (INV-7).
    stopped: Option<Error>,
}

impl<'b> Scan<'b> {
    fn run(bytes: &[u8], budget: &'b mut Budget) -> Result<(), Error> {
        let left = budget.bytes.checked_sub(bytes.len());
        budget.bytes = left.ok_or(Error::BytesSpent)?;
        let mut scan = Self {
            budget,
            open: 0,
            stopped: None,
        };
        let mut input = serde_json::Deserializer::from_slice(bytes);
        let read = scan.deserialize(&mut input).and_then(|()| input.end());
        read.map_err(|_| scan.stopped.unwrap_or(Error::Malformed))
    }

    fn enter<E: de::Error>(&mut self) -> Result<(), E> {
        if self.open >= self.budget.depth {
            return Err(self.stop(Error::DepthSpent));
        }
        self.open += 1;
        Ok(())
    }

    fn charge_item<E: de::Error>(&mut self) -> Result<(), E> {
        let left = self.budget.items.checked_sub(1);
        self.budget.items = left.ok_or_else(|| self.stop(Error::ItemsSpent))?;
        Ok(())
    }

    fn stop<E: de::Error>(&mut self, why: Error) -> E {
        self.stopped = Some(why);
        E::custom("stopped")
    }
}

impl<'de> DeserializeSeed<'de> for &mut Scan<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, input: D) -> Result<(), D::Error> {
        input.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for &mut Scan<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<(), A::Error> {
        self.enter()?;
        while list.next_element_seed(&mut *self)?.is_some() {
            self.charge_item()?;
        }
        self.open -= 1;
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut object: A) -> Result<(), A::Error> {
        self.enter()?;
        // Ordered, not hashed: wasm32 has no random keys for a hash.
        let mut keys = BTreeSet::new();
        while let Some(key) = object.next_key::<String>()? {
            self.charge_item()?;
            if !keys.insert(key) {
                return Err(self.stop(Error::DuplicateKey));
            }
            object.next_value_seed(&mut *self)?;
        }
        self.open -= 1;
        Ok(())
    }
}
