use std::fmt;

use inkfold_crypto::hpke::HpkeError;

/// Why a call failed. None of them carries anything from the input (INV-7). The first seven are the
/// reader's own, in the order of its checks (SCR-046, decision 4); it stops at the first that applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The container is longer than [`crate::Budget::bytes`]. Nothing was read.
    OverBudget,
    /// The container ends inside the header or inside the encapsulation.
    CutShort,
    /// The container does not start with `"VE"`.
    WrongMagic,
    /// The version is not `0x01`.
    UnknownVersion,
    /// The suite is not one of spec B6.6: the envelope may be newer than this program.
    UnknownSuite,
    /// The suite is one of spec B6.6, but not that of the caller's key.
    WrongSuite,
    /// The length of the encapsulation is not the one its suite fixes.
    WrongLength,
    /// The container is well formed, or was still to be written, and HPKE failed.
    Hpke(HpkeError),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::OverBudget => "the envelope is longer than the budget allows",
            Self::CutShort => "the envelope is cut short",
            Self::WrongMagic => "the input is not an envelope",
            Self::UnknownVersion => "the envelope has an unknown version",
            Self::UnknownSuite => "the envelope has an unknown suite",
            Self::WrongSuite => "the envelope is for a key of another suite",
            Self::WrongLength => "the envelope gives a wrong length for its encapsulation",
            Self::Hpke(error) => return error.fmt(f),
        })
    }
}

impl std::error::Error for Error {}
