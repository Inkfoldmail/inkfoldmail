//! How a label and fields become signed bytes or associated data, and the strict reader of those bytes
//! (spec B6.12, SCR-007 Changes 1 and 2): `label ‖ LP(field 1) ‖ LP(field 2) ‖ …`. `LP(x)` is the length of `x` as
//! an unsigned 64-bit big-endian integer, then `x`.
//!
//! Not reviewed by a cryptographer. This `LP` is the one of B6.1 and B6.12 only. The envelope's associated data and
//! the input of the hash of the edge seal (B5.2 steps 3 and 7) keep their own form, and nothing here may build them.
//!
//! There is no boolean: the accepted text does not say which byte is true. An object with one cannot be written yet.
//!
//! No type here that holds content derives `Debug`.

use core::fmt;

use crate::labels::Label;

#[cfg(test)]
mod tests;

/// The bytes of an `LP` before its content.
const PREFIX: usize = 8;

/// A field to write. A key, a hash, a signature, a ciphertext and a file are [`Value::Bytes`]; a name out of a fixed
/// set is [`Value::Text`].
pub enum Value<'a> {
    Bytes(&'a [u8]),
    /// A UUID or another 16-byte id, in the order in which its text form shows the bytes.
    Id(&'a [u8; 16]),
    U32(u32),
    U64(u64),
    /// Written as it is: nothing is normalised.
    Text(&'a str),
    /// A field that may be absent.
    Optional(Option<&'a Value<'a>>),
    List(&'a [Value<'a>]),
    /// A nested structure: its fields, without a label.
    Structure(&'a [Value<'a>]),
}

impl Value<'_> {
    /// The length of the field without its own prefix.
    fn len(&self) -> usize {
        match self {
            Self::Bytes(bytes) => bytes.len(),
            Self::Id(id) => id.len(),
            Self::U32(_) => size_of::<u32>(),
            Self::U64(_) => size_of::<u64>(),
            Self::Text(text) => text.len(),
            Self::Optional(inside) => 1 + inside.map_or(0, Self::len),
            Self::List(fields) | Self::Structure(fields) => prefixed_len(fields),
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        match self {
            Self::Bytes(bytes) => out.extend_from_slice(bytes),
            Self::Id(id) => out.extend_from_slice(*id),
            Self::U32(number) => out.extend_from_slice(&number.to_be_bytes()),
            Self::U64(number) => out.extend_from_slice(&number.to_be_bytes()),
            Self::Text(text) => out.extend_from_slice(text.as_bytes()),
            Self::Optional(None) => out.push(0),
            Self::Optional(Some(inside)) => {
                out.push(1);
                inside.write(out);
            }
            Self::List(fields) | Self::Structure(fields) => write_prefixed(fields, out),
        }
    }
}

/// The length of `fields` as [`write_prefixed`] writes them. For the key wraps of `inkfold-crypto` only.
#[must_use]
pub fn prefixed_len(fields: &[Value<'_>]) -> usize {
    fields.iter().map(|field| PREFIX + field.len()).sum()
}

/// Appends `LP(field 1) ‖ LP(field 2) ‖ …` without a label. For the key wraps of `inkfold-crypto` only.
pub fn write_prefixed(fields: &[Value<'_>], out: &mut Vec<u8>) {
    for field in fields {
        out.extend_from_slice(&(field.len() as u64).to_be_bytes());
        field.write(out);
    }
}

/// Appends `label ‖ LP(field 1) ‖ LP(field 2) ‖ …` to `out`, with the fields in the order of the object's
/// definition.
///
/// For a secret, `out` is the inside of a `Zeroizing`. It grows at most once, before anything is appended. Growing
/// leaves what `out` already held in the old memory, so a buffer with a secret in it needs the room beforehand.
pub fn write(label: Label, fields: &[Value<'_>], out: &mut Vec<u8>) {
    let label = label.as_bytes();
    out.reserve(label.len() + prefixed_len(fields));
    out.extend_from_slice(label);
    write_prefixed(fields, out);
}

/// What a reader may still use (INV-5). The caller sets it: this crate has no default.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Budget {
    /// Bytes of input that may still be read. [`read`] takes the whole input out of it at once, so the bytes of a
    /// list or a nested structure are not charged a second time.
    pub bytes: usize,
    /// Fields that may still be read, at all levels together: one for each length prefix.
    pub fields: usize,
}

/// Why a reader returned nothing. None carries data (INV-7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The input does not start with the label expected.
    WrongLabel,
    /// The [`Budget`] does not cover the bytes or the fields.
    OverBudget,
    /// A length, or the prefix that holds it, runs past the end.
    PastEnd,
    /// The field has another width than its definition states.
    WrongWidth,
    /// The input ends where a field should start.
    MissingField,
    /// The text is not valid UTF-8.
    NotUtf8,
    /// The value is not one of the fixed ones.
    UnknownValue,
    /// Bytes are left over.
    LeftOver,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::WrongLabel => "the input does not start with the expected label",
            Self::OverBudget => "the input is larger than the budget allows",
            Self::PastEnd => "a length runs past the end of the input",
            Self::WrongWidth => "a field has the wrong width",
            Self::MissingField => "a field is missing",
            Self::NotUtf8 => "a text is not valid UTF-8",
            Self::UnknownValue => "a field has a value that is not allowed",
            Self::LeftOver => "bytes are left over",
        })
    }
}

impl core::error::Error for Refusal {}

/// Reads an object of exactly `N` fields: the label first, then the fields, then the end of the input.
///
/// # Errors
///
/// [`Refusal::WrongLabel`] before anything else, then [`Refusal::OverBudget`] if the budget does not cover the whole
/// input, then [`Refusal::OverBudget`], [`Refusal::MissingField`], [`Refusal::PastEnd`] or [`Refusal::LeftOver`].
pub fn read<'a, const N: usize>(
    label: Label,
    input: &'a [u8],
    budget: &mut Budget,
) -> Result<[Field<'a>; N], Refusal> {
    let rest = input
        .strip_prefix(label.as_bytes())
        .ok_or(Refusal::WrongLabel)?;
    budget.bytes = budget
        .bytes
        .checked_sub(input.len())
        .ok_or(Refusal::OverBudget)?;
    exactly(rest, budget)
}

/// `N` prefixed fields and nothing behind them. The caller has charged the bytes of `rest`. For the key wraps of
/// `inkfold-crypto` only.
///
/// # Errors
///
/// [`Refusal::OverBudget`], [`Refusal::MissingField`], [`Refusal::PastEnd`] or [`Refusal::LeftOver`].
pub fn exactly<'a, const N: usize>(
    mut rest: &'a [u8],
    budget: &mut Budget,
) -> Result<[Field<'a>; N], Refusal> {
    let mut fields = [Field(&[]); N];
    for field in &mut fields {
        *field = next(&mut rest, budget)?;
    }
    if rest.is_empty() {
        Ok(fields)
    } else {
        Err(Refusal::LeftOver)
    }
}

/// Takes one `LP` off the start of `rest`. [`read`] has charged every byte of `rest`, so a length within `rest` is
/// within the budget too.
fn next<'a>(rest: &mut &'a [u8], budget: &mut Budget) -> Result<Field<'a>, Refusal> {
    if rest.is_empty() {
        return Err(Refusal::MissingField);
    }
    budget.fields = budget.fields.checked_sub(1).ok_or(Refusal::OverBudget)?;
    let (prefix, after) = rest.split_first_chunk::<PREFIX>().ok_or(Refusal::PastEnd)?;
    let length = u64::from_be_bytes(*prefix);
    // Compared as 64 bits: on wasm32 a `usize` would cut the length off.
    if length > after.len() as u64 {
        return Err(Refusal::PastEnd);
    }
    let length = usize::try_from(length).map_err(|_| Refusal::PastEnd)?;
    let (field, after) = after.split_at_checked(length).ok_or(Refusal::PastEnd)?;
    *rest = after;
    Ok(Field(field))
}

/// A field that was read: a part of the input, without its prefix. The caller says what it is.
#[derive(Clone, Copy)]
pub struct Field<'a>(&'a [u8]);

impl<'a> Field<'a> {
    #[must_use]
    pub fn bytes(self) -> &'a [u8] {
        self.0
    }

    /// An id, a key or anything else of a fixed width.
    ///
    /// # Errors
    ///
    /// [`Refusal::WrongWidth`].
    pub fn array<const N: usize>(self) -> Result<&'a [u8; N], Refusal> {
        self.0.try_into().map_err(|_| Refusal::WrongWidth)
    }

    /// # Errors
    ///
    /// [`Refusal::WrongWidth`].
    pub fn u32(self) -> Result<u32, Refusal> {
        self.array().copied().map(u32::from_be_bytes)
    }

    /// # Errors
    ///
    /// [`Refusal::WrongWidth`].
    pub fn u64(self) -> Result<u64, Refusal> {
        self.array().copied().map(u64::from_be_bytes)
    }

    /// # Errors
    ///
    /// [`Refusal::NotUtf8`].
    pub fn text(self) -> Result<&'a str, Refusal> {
        core::str::from_utf8(self.0).map_err(|_| Refusal::NotUtf8)
    }

    /// The one of `names` that the field holds.
    ///
    /// # Errors
    ///
    /// [`Refusal::NotUtf8`], or [`Refusal::UnknownValue`] for a text that is not in `names`.
    pub fn name(self, names: &[&'static str]) -> Result<&'static str, Refusal> {
        let text = self.text()?;
        names
            .iter()
            .copied()
            .find(|name| *name == text)
            .ok_or(Refusal::UnknownValue)
    }

    /// A field that may be absent: `None` if it is.
    ///
    /// # Errors
    ///
    /// [`Refusal::WrongWidth`] without a marker, [`Refusal::UnknownValue`] for a marker other than `0x00` and
    /// `0x01`, [`Refusal::LeftOver`] for bytes behind a `0x00`.
    pub fn optional(self) -> Result<Option<Self>, Refusal> {
        match self.0 {
            [] => Err(Refusal::WrongWidth),
            [0] => Ok(None),
            [0, ..] => Err(Refusal::LeftOver),
            [1, inside @ ..] => Ok(Some(Self(inside))),
            _ => Err(Refusal::UnknownValue),
        }
    }

    /// The items of a list. The vector holds 2 words for each item; `budget.fields` bounds it.
    ///
    /// # Errors
    ///
    /// [`Refusal::OverBudget`] or [`Refusal::PastEnd`].
    pub fn list(self, budget: &mut Budget) -> Result<Vec<Self>, Refusal> {
        let mut rest = self.0;
        let mut items = Vec::new();
        while !rest.is_empty() {
            items.push(next(&mut rest, budget)?);
        }
        Ok(items)
    }

    /// The fields of a nested structure of exactly `N` fields.
    ///
    /// # Errors
    ///
    /// [`Refusal::OverBudget`], [`Refusal::MissingField`], [`Refusal::PastEnd`] or [`Refusal::LeftOver`].
    pub fn structure<const N: usize>(self, budget: &mut Budget) -> Result<[Self; N], Refusal> {
        exactly(self.0, budget)
    }
}
