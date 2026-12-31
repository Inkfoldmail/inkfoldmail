//! The check of one configuration file: size, key, mark, signature, and only then the text (SCR-033, "Order of refusals",
//! rows 5 to 14). The values of the fields are judged here too, and [`Verified`] says so when it is asked for one (row 15).

use core::fmt;

use inkfold_signed::fields::{self, Value};
use inkfold_signed::{ed25519, labels};
use sha2::{Digest, Sha256};

use crate::fields::{Access, Client, Dkim, Edge, Fields, LISTS, Link, Pin, Public, Schema, Vault};
use crate::reader::parse;

#[cfg(test)]
mod tests;

/// The whole file, signature included. One byte of TOML is the least.
const SIZES: core::ops::RangeInclusive<usize> = ed25519::SIGNATURE_LEN + 1..=MAX_LEN;
pub(crate) const MAX_LEN: usize = 65_536;

/// The version, 8 bytes, and the SHA-256 of the file.
pub(crate) const MARK_LEN: usize = 40;

/// Why a configuration is refused, in the order in which it is looked at. None carries data (INV-7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A directory or a file is missing, is not of the kind, the owner or the mode that it must be, or cannot be read.
    Files,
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
    /// A value is out of its range, or the program needs a table that is absent.
    Value,
    /// The mark could not be raised.
    MarkWrite,
}

impl Error {
    /// What the program prints behind its name before it ends, and nothing else (SCR-033, decision 7): one constant text for each kind.
    /// `inkfold_obs::refuse` writes it.
    #[must_use]
    pub fn line(self) -> &'static str {
        match self {
            Self::Files => "a file of the configuration is missing or is not as it must be",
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
            Self::Value => "the configuration has a wrong value or lacks a table",
            Self::MarkWrite => "the mark of the configuration cannot be raised",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.line())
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
    fields: Result<Fields, Error>,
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

    /// Every value of the file is in its range, also those that this program does not read. Each accessor below asks it.
    pub(crate) fn fields(&self) -> Result<&Fields, Error> {
        self.fields.as_ref().map_err(|error| *error)
    }

    /// How many accounts the install is for, from 1 to 250.
    ///
    /// # Errors
    ///
    /// [`Error::Value`], here and below, if it is absent, or if any value of the file is out of its range.
    pub fn accounts(&self) -> Result<u8, Error> {
        self.fields()?.accounts.ok_or(Error::Value)
    }

    /// # Errors
    ///
    /// As [`Verified::accounts`].
    pub fn access(&self) -> Result<Access, Error> {
        self.fields()?.access.ok_or(Error::Value)
    }

    /// # Errors
    ///
    /// As [`Verified::accounts`].
    pub fn edge(&self) -> Result<&Edge, Error> {
        self.fields()?.edge.as_ref().ok_or(Error::Value)
    }

    /// # Errors
    ///
    /// As [`Verified::accounts`].
    pub fn vault(&self) -> Result<&Vault, Error> {
        self.fields()?.vault.as_ref().ok_or(Error::Value)
    }

    /// From 1 to 7 entries.
    ///
    /// # Errors
    ///
    /// As [`Verified::accounts`].
    pub fn dkim(&self) -> Result<&[Dkim], Error> {
        let list = &self.fields()?.dkim;
        if list.is_empty() {
            return Err(Error::Value);
        }
        Ok(list)
    }

    /// # Errors
    ///
    /// As [`Verified::accounts`].
    pub fn link(&self) -> Result<&Link, Error> {
        self.fields()?.link.as_ref().ok_or(Error::Value)
    }

    /// # Errors
    ///
    /// As [`Verified::accounts`].
    pub fn client(&self) -> Result<&Client, Error> {
        self.fields()?.client.as_ref().ok_or(Error::Value)
    }

    /// # Errors
    ///
    /// As [`Verified::accounts`].
    pub fn public(&self) -> Result<&Public, Error> {
        self.fields()?.public.as_ref().ok_or(Error::Value)
    }

    /// The pinned accounts, in the order of the file. Empty if it pins none.
    ///
    /// # Errors
    ///
    /// [`Error::Value`] if any value of the file is out of its range. An absent list is no error.
    pub fn pins(&self) -> Result<&[Pin], Error> {
        Ok(&self.fields()?.pins)
    }
}

/// Checks `file` with the owner's public `key`, for the install `install_id`, against the program's `mark`.
///
/// Call it on the main thread, before there is another one (SCR-074, part 1).
///
/// # Errors
///
/// The first [`Error`] that applies, in the order of its variants; `Shape` for a text that is not UTF-8 comes before
/// `Budget`. Never `Files` or `MarkWrite`, which are [`installed`](crate::installed)'s, and never `Value`: that is what the
/// accessors of [`Verified`] give, because an old file is called old first (rows 14 and 15).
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
        fields: schema.fields(),
    })
}

/// The step behind the signature, for the fuzz target.
///
/// # Errors
///
/// [`Error::Shape`], [`Error::Budget`] or [`Error::Value`].
#[cfg(feature = "fuzzing")]
pub fn parse_unsigned(toml: &[u8]) -> Result<(), Error> {
    let schema: Schema = parse(toml, &LISTS)?;
    schema.fields().map(|_| ())
}
