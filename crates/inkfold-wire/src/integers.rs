//! The integers of the API (SCR-053, decision 5; RFC 8620, section 1.3).

use serde::{Deserialize, Serialize};

use crate::Error;

/// 2^53 − 1. Above it a client that keeps numbers as `f64` rounds without a word.
const MAX: u64 = (1 << 53) - 1;

/// An integer from −(2^53 − 1) to 2^53 − 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "i64", into = "i64")]
pub struct Int(i64);

/// An integer from 0 to 2^53 − 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u64", into = "u64")]
pub struct UnsignedInt(u64);

/// An integer from `MIN` to `MAX`, both allowed, and never outside the range of [`Int`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "i64")]
pub struct Between<const MIN: i64, const MAX: i64>(Int);

/// [`Error::WrongShape`] for a number out of range.
impl TryFrom<i64> for Int {
    type Error = Error;

    fn try_from(number: i64) -> Result<Self, Error> {
        if number.unsigned_abs() > MAX {
            return Err(Error::WrongShape);
        }
        Ok(Self(number))
    }
}

/// [`Error::WrongShape`] for a number out of range.
impl TryFrom<u64> for UnsignedInt {
    type Error = Error;

    fn try_from(number: u64) -> Result<Self, Error> {
        if number > MAX {
            return Err(Error::WrongShape);
        }
        Ok(Self(number))
    }
}

/// [`Error::WrongShape`] for a number out of range.
impl<const MIN: i64, const MAX: i64> TryFrom<i64> for Between<MIN, MAX> {
    type Error = Error;

    fn try_from(number: i64) -> Result<Self, Error> {
        if !(MIN..=MAX).contains(&number) {
            return Err(Error::WrongShape);
        }
        Int::try_from(number).map(Self)
    }
}

impl Int {
    #[must_use]
    pub const fn get(self) -> i64 {
        self.0
    }
}

impl UnsignedInt {
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl<const MIN: i64, const MAX: i64> Between<MIN, MAX> {
    #[must_use]
    pub const fn get(self) -> i64 {
        self.0.get()
    }
}

impl From<Int> for i64 {
    fn from(number: Int) -> Self {
        number.0
    }
}

impl From<UnsignedInt> for u64 {
    fn from(number: UnsignedInt) -> Self {
        number.0
    }
}
