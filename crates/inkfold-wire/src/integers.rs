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
