//! The check of one configuration file: size, key, mark, signature, and only then the text (SCR-033, "Order of refusals",
//! rows 5 to 14).

use core::fmt;

use inkfold_signed::fields::{self, Value};
use inkfold_signed::{ed25519, labels};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::reader::{Lists, parse};

#[cfg(test)]
mod tests;

/// The whole file, signature included. One byte of TOML is the least.
const SIZES: core::ops::RangeInclusive<usize> = ed25519::SIGNATURE_LEN + 1..=65_536;

/// The version, 8 bytes, and the SHA-256 of the file.
const MARK_LEN: usize = 40;

/// The one schema. Card T27c2 adds the other fields.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Schema {
    /// Signed, so that 0 and what is below it are read, and then refused as a version.
    version: i64,
    install_id: String,
}

/// The lists that [`Schema`] has: none yet.
const LISTS: Lists = Lists {
    arrays: &[],
    tables: &[],
};

/// Why a configuration is refused, in the order in which it is looked at. None carries data (INV-7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The file has under 65 or over 65,536 bytes.
    Size,
    /// The key has not 32 bytes, is no point, or is one of small order.
    Key,
    /// The mark has not 40 bytes, or no version from 1 to 2^63 − 1.
    Mark,
    /// The key did not sign the file.
    Signature,
    /// The text is not UTF-8, not TOML, or not of the schema.
    Shape,
    /// The text has more items, parts or levels than one file may have.
    Budget,
    /// The version is below 1.
    Version,
    /// The file is for another install.
    Install,
    /// The version is below the mark's.
    Older,
    /// It is the mark's version, and another file.
    Replaced,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Size => "the configuration is too short or too long",
            Self::Key => "the key of the configuration is no key",
            Self::Mark => "the mark of the configuration is no mark",
            Self::Signature => "the configuration has no good signature",
            Self::Shape => "the configuration does not have the expected form",
            Self::Budget => "the configuration has too many parts",
            Self::Version => "the version of the configuration is below 1",
            Self::Install => "the configuration is for another install",
            Self::Older => "the configuration is older than the last one",
            Self::Replaced => "the configuration has the version of another one",
        })
    }
}

impl core::error::Error for Error {}

/// A configuration that [`load`] has accepted. Nothing else makes one:
///
/// ```compile_fail,E0451
/// let made = inkfold_config::Verified { version: 7, install_id: [0; 16], mark: [0; 40] };
/// ```
pub struct Verified {
    version: u64,
    install_id: [u8; 16],
    mark: [u8; MARK_LEN],
}

impl Verified {
    /// From 1 to 2^63 − 1.
    #[must_use]
    pub fn version(&self) -> u64 {
        self.version
    }

    #[must_use]
    pub fn install_id(&self) -> &[u8; 16] {
        &self.install_id
    }

    /// The mark of this file. If it is not the old one, the caller stores it before it uses a setting.
    #[must_use]
    pub fn mark(&self) -> &[u8; MARK_LEN] {
        &self.mark
    }
}

/// Checks `file` with the owner's public `key`, for the install `install_id`, against the program's `mark`.
///
/// Call it on the main thread, before there is another one (SCR-074, part 1).
///
/// # Errors
///
/// The first [`Error`] that applies, in the order of its variants; `Shape` for a text that is not UTF-8 comes before
/// `Budget`.
pub fn load(
    file: &[u8],
    key: &[u8],
    install_id: &[u8; 16],
    mark: &[u8],
) -> Result<Verified, Error> {
    if !SIZES.contains(&file.len()) {
        return Err(Error::Size);
    }
    let (signature, toml) = file.split_first_chunk().ok_or(Error::Size)?;
    let key = key.try_into().map_err(|_| Error::Key)?;
    if !ed25519::usable(key) {
        return Err(Error::Key);
    }
    let old: &[u8; MARK_LEN] = mark.try_into().map_err(|_| Error::Mark)?;
    let least = u64::from_be_bytes(*old.first_chunk().ok_or(Error::Mark)?);
    if least == 0 || i64::try_from(least).is_err() {
        return Err(Error::Mark);
    }

    let mut signed = Vec::new();
    fields::write(labels::CONFIG, &[Value::Bytes(toml)], &mut signed);
    ed25519::verify(labels::CONFIG, key, &signed, signature).map_err(|_| Error::Signature)?;

    let schema: Schema = parse(toml, &LISTS)?;
    let version = u64::try_from(schema.version).map_err(|_| Error::Version)?;
    if version == 0 {
        return Err(Error::Version);
    }
    // Compared as text, so another form of the same id is refused too.
    if schema.install_id != format!("{:032x}", u128::from_be_bytes(*install_id)) {
        return Err(Error::Install);
    }

    let mut new = [0; MARK_LEN];
    let (head, hash) = new.split_at_mut(size_of::<u64>());
    head.copy_from_slice(&version.to_be_bytes());
    hash.copy_from_slice(&Sha256::digest(file));
    if version < least {
        return Err(Error::Older);
    }
    if version == least && new != *old {
        return Err(Error::Replaced);
    }
    Ok(Verified {
        version,
        install_id: *install_id,
        mark: new,
    })
}

/// The step behind the signature, for the fuzz target.
///
/// # Errors
///
/// [`Error::Shape`] or [`Error::Budget`].
#[cfg(feature = "fuzzing")]
pub fn parse_unsigned(toml: &[u8]) -> Result<(), Error> {
    parse::<Schema>(toml, &LISTS).map(|_| ())
}
