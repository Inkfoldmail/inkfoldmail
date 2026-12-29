#![forbid(unsafe_code)]
//! The arithmetic of the hash-chained audit log (spec B5.9): `h_n = SHA-256(h_{n-1} ‖ entry)`.
//!
//! An entry is opaque bytes here. The crate stores nothing, and it does not say how a chain starts: the
//! caller makes the first [`Head`].

use std::cmp::Ordering;
use std::fmt;

use sha2::{Digest, Sha256};

/// The end of a chain: the number of its last entry and the hash up to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    pub seq: u64,
    pub hash: [u8; 32],
}

/// One row as it was stored, not yet trusted. No `Debug`: an entry can name a person (INV-7).
#[derive(Clone, Copy)]
pub struct StoredLink<'a> {
    pub seq: u64,
    pub prev_hash: &'a [u8],
    pub entry: &'a [u8],
    pub hash: &'a [u8],
}

/// Why there is no new head. If several things are wrong with a stored link, it is the first in this order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The head has the largest `seq` there is, so nothing can follow it.
    SeqExhausted,
    /// The stored `seq` is not the next one.
    WrongSeq,
    /// The stored `prev_hash` is not the hash of the head, or not 32 bytes long.
    WrongPrevHash,
    /// The stored `hash` is not what the step gives for this entry, or not 32 bytes long.
    WrongHash,
}

/// How a head that arrived relates to the one that is held.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arrived {
    /// The same `seq` and the same hash.
    Same,
    /// The same `seq` and another hash: one of the two chains was rewritten. B5.9 asks for an alert.
    Fork,
    /// Its `seq` is lower.
    Behind,
    /// Its `seq` is higher. **This proves nothing:** two heads cannot show that the newer chain contains the
    /// older one. A chain that was rewritten and then grew is also ahead.
    Ahead,
}

impl Head {
    /// The head after `entry` is added.
    ///
    /// Its `seq` is always one more than the old one, so no entry can have the number 0. Which entry `seq`
    /// counts from is still open (SCR-036, card T27d).
    ///
    /// # Errors
    ///
    /// [`Error::SeqExhausted`].
    pub fn next(&self, entry: &[u8]) -> Result<Self, Error> {
        let seq = self.seq.checked_add(1).ok_or(Error::SeqExhausted)?;
        let hash = Sha256::new()
            .chain_update(self.hash)
            .chain_update(entry)
            .finalize()
            .into();
        Ok(Self { seq, hash })
    }

    /// Checks the stored link that should follow this head, which the caller trusts, and gives the new head.
    /// To check a whole chain, call it once for each row, in order.
    ///
    /// It cannot see that the last entries of a chain were cut off. Only a head that was kept somewhere else
    /// shows that, through [`Head::compare`].
    ///
    /// # Errors
    ///
    /// Any [`Error`].
    pub fn check(&self, link: &StoredLink<'_>) -> Result<Self, Error> {
        let next = self.next(link.entry)?;
        if link.seq != next.seq {
            Err(Error::WrongSeq)
        } else if link.prev_hash != self.hash {
            Err(Error::WrongPrevHash)
        } else if link.hash != next.hash {
            Err(Error::WrongHash)
        } else {
            Ok(next)
        }
    }

    /// Compares this head, which is held, with one that arrived.
    #[must_use]
    pub fn compare(&self, arrived: &Self) -> Arrived {
        match arrived.seq.cmp(&self.seq) {
            Ordering::Less => Arrived::Behind,
            Ordering::Greater => Arrived::Ahead,
            Ordering::Equal if arrived.hash == self.hash => Arrived::Same,
            Ordering::Equal => Arrived::Fork,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::SeqExhausted => "the chain cannot grow further",
            Self::WrongSeq => "the number of the entry is not the next one",
            Self::WrongPrevHash => "the previous hash is not that of the head",
            Self::WrongHash => "the hash does not match the entry",
        })
    }
}

impl std::error::Error for Error {}
