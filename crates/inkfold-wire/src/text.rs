//! What the eight types that are a string in JSON have in common (SCR-053).

use serde::Deserialize;
use serde::de::{Deserializer, Error as _};

use crate::{Budget, Error};

/// A value with exactly one text. `parse` takes only what `text` writes: two texts for one id would get past
/// the check for a key given twice.
pub(crate) trait TextForm: Sized {
    fn text(&self) -> String;
    fn parse(text: &str) -> Option<Self>;
}

pub(crate) fn from_text<T: TextForm>(text: &str, budget: &mut Budget) -> Result<T, Error> {
    let left = budget.bytes.checked_sub(text.len());
    budget.bytes = left.ok_or(Error::BytesSpent)?;
    T::parse(text).ok_or(Error::WrongShape)
}

/// The error has a text of its own: one of `serde` would quote the input (INV-7).
pub(crate) fn deserialize<'de, T: TextForm, D: Deserializer<'de>>(input: D) -> Result<T, D::Error> {
    let text = String::deserialize(input)?;
    T::parse(&text).ok_or_else(|| D::Error::custom("not the text of such a value"))
}

/// The public side of a [`TextForm`]. No `Display`: a value goes into text only where the code says so.
macro_rules! text_form {
    ($name:ident $(<$n:ident>)?) => {
        impl $(<const $n: usize>)? $name $(<$n>)? {
            /// The one text of the value, as it stands in JSON between the quotes.
            #[must_use]
            pub fn to_text(&self) -> String {
                $crate::text::TextForm::text(self)
            }

            /// Reads a text that comes from outside JSON, a URL for example. It takes the length of the text
            /// out of `budget.bytes`, also when it then fails, unless the error is
            /// [`Error::BytesSpent`](crate::Error::BytesSpent), which takes nothing. `items` and `depth`
            /// play no part.
            ///
            /// # Errors
            ///
            /// [`Error::BytesSpent`](crate::Error::BytesSpent), or
            /// [`Error::WrongShape`](crate::Error::WrongShape) for any text that
            /// [`to_text`](Self::to_text) does not write.
            pub fn from_text(
                text: &str,
                budget: &mut $crate::Budget,
            ) -> Result<Self, $crate::Error> {
                $crate::text::from_text(text, budget)
            }
        }

        /// The name of the type and no value (INV-7).
        impl $(<const $n: usize>)? ::core::fmt::Debug for $name $(<$n>)? {
            fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                f.write_str(stringify!($name))
            }
        }

        impl $(<const $n: usize>)? ::serde::Serialize for $name $(<$n>)? {
            fn serialize<S: ::serde::Serializer>(&self, output: S) -> Result<S::Ok, S::Error> {
                output.serialize_str(&self.to_text())
            }
        }

        impl<'de $(, const $n: usize)?> ::serde::Deserialize<'de> for $name $(<$n>)? {
            fn deserialize<D: ::serde::Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
                $crate::text::deserialize(input)
            }
        }
    };
}

pub(crate) use text_form;
