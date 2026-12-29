//! The bytes of a `KeyBundle` (spec B6.10, SCR-049): `label ‖ LP(field 1) ‖ … ‖ LP(field 8) ‖ signature`.
//!
//! Not reviewed by a cryptographer. Until `device_list_hash` has a defined content and somebody makes `install_id`,
//! only tests sign a `KeyBundle`.

use core::fmt;
use core::time::Duration;

use inkfold_crypto::ed25519::{self, SIGNATURE_LEN, SigningKey};
use inkfold_crypto::fields::{self, Refusal, Value};
use inkfold_crypto::hpke::Suite;
use inkfold_crypto::labels::KEYBUNDLE;

use crate::{AikPublic, Budget, Contents, ReadBundle, ReadError, sealed};

/// What the caller gives [`Reader`] for one `KeyBundle`. No larger one is written or accepted, whatever budget a
/// reader gets. The fields are the eight, and the two inside `mek_pub`.
pub const BUDGET: Budget = Budget {
    bytes: 16_384,
    fields: 10,
};

/// The fields of a `KeyBundle` that the edge's check does not look at.
#[derive(Clone, Copy)]
pub struct Keys<'a> {
    /// At least one byte. Nothing here looks inside.
    pub cert: &'a [u8],
    pub mek_pub: MekPub<'a>,
    /// Always empty: no text defines a push key, and the text that does takes a new label.
    pub push_pubs: [u8; 0],
    /// Any 32 bytes: which hash it is, and over what, is not defined yet.
    pub device_list_hash: [u8; 32],
}

/// The public key that mail is sealed to, and its suite.
#[derive(Clone, Copy)]
pub struct MekPub<'a> {
    pub suite: Suite,
    /// As [`inkfold_crypto::hpke::seal_once`] takes it. It has the length of its suite and may still be no valid key.
    pub key: &'a [u8],
}

/// The reader of a `KeyBundle`: the only one that [`crate::check`] takes.
///
/// Called by itself, [`ReadBundle::read`] checks the signature and the form. It does **not** check the account, the
/// install, the version or the expiry, so nothing may be sealed to the keys it returns: only to those of a
/// [`crate::ValidBundle`].
pub struct Reader;

impl sealed::Sealed for Reader {}

impl ReadBundle for Reader {
    type Keys<'a> = Keys<'a>;

    /// This does not check the account, the install, the version or the expiry: [`crate::check`] does.
    ///
    /// The order is that of SCR-049, decision 7. A wrong label is [`ReadError::Malformed`]. A pinned key that cannot
    /// be used is [`ReadError::NotSigned`], so that can also mean that the store of the pins is damaged.
    ///
    /// The budget is charged once, before anything is read: the whole input and ten fields. It stays charged after
    /// a later refusal, and [`ReadError::OverBudget`] takes nothing.
    fn read<'a>(
        &self,
        aik: &AikPublic,
        signed: &'a [u8],
        budget: &mut Budget,
    ) -> Result<Contents<Keys<'a>>, ReadError> {
        let (Some(bytes), Some(fields)) = (
            budget.bytes.checked_sub(signed.len()),
            budget.fields.checked_sub(BUDGET.fields),
        ) else {
            return Err(ReadError::OverBudget);
        };
        *budget = Budget { bytes, fields };
        if signed.len() > BUDGET.bytes {
            return Err(ReadError::Malformed);
        }
        let (signed_part, signature) = signed
            .split_last_chunk::<SIGNATURE_LEN>()
            .ok_or(ReadError::Malformed)?;
        // It compares the label before the signature. Too few bytes behind the label leave a part that is shorter
        // than the label.
        ed25519::verify(KEYBUNDLE, &aik.0, signed_part, signature).map_err(
            |refusal| match refusal {
                ed25519::Refusal::WrongLabel => ReadError::Malformed,
                ed25519::Refusal::NotSigned => ReadError::NotSigned,
            },
        )?;
        contents(signed_part).map_err(|_| ReadError::Malformed)
    }
}

/// The fields of a signed part whose signature holds.
fn contents(signed_part: &[u8]) -> Result<Contents<Keys<'_>>, Refusal> {
    let mut budget = fields::Budget {
        bytes: signed_part.len(),
        fields: BUDGET.fields,
    };
    let [
        account,
        version,
        cert,
        mek_pub,
        push_pubs,
        device_list_hash,
        expires,
        install,
    ] = fields::read(KEYBUNDLE, signed_part, &mut budget)?;
    let [suite, key] = mek_pub.structure(&mut budget)?;
    let suite = Suite::from_number(u16::from_be_bytes(*suite.array()?));
    let mek_pub = MekPub {
        suite: suite.ok_or(Refusal::UnknownValue)?,
        key: key.bytes(),
    };
    if cert.bytes().is_empty() || mek_pub.key.len() != mek_pub.suite.public_key_len() {
        return Err(Refusal::WrongWidth);
    }
    Ok(Contents {
        account: *account.array()?,
        install: *install.array()?,
        version: version.u64()?,
        expires: Duration::from_secs(expires.u64()?),
        keys: Keys {
            cert: cert.bytes(),
            mek_pub,
            push_pubs: *push_pubs.array()?,
            device_list_hash: *device_list_hash.array()?,
        },
    })
}

/// Why no `KeyBundle` was written. None carries data (INV-7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteError {
    /// `cert` is empty.
    EmptyCert,
    /// The key in `mek_pub` has another length than its suite's.
    MekPubLength,
    /// `expires` is not a whole number of seconds.
    ExpiresNotWhole,
    /// It would be larger than [`BUDGET`] allows.
    TooLarge,
    /// The signature could not be made. It cannot happen: the bytes start with the label.
    NotSigned,
}

impl fmt::Display for WriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::EmptyCert => "the certificate is empty",
            Self::MekPubLength => "the public key has the wrong length for its suite",
            Self::ExpiresNotWhole => "the expiry is not a whole number of seconds",
            Self::TooLarge => "the key bundle would be too large",
            Self::NotSigned => "the key bundle could not be signed",
        })
    }
}

impl core::error::Error for WriteError {}

/// Writes a `KeyBundle` and signs it with the account's AIK. The same contents and key give the same bytes, but
/// whoever has the key can make other signatures that hold, so nothing may rest on a `KeyBundle` being unique.
///
/// # Errors
///
/// Any [`WriteError`]. What it refuses, [`Reader`] would refuse too, but for a part of a second in `expires`, which
/// would be lost.
pub fn write(contents: &Contents<Keys<'_>>, aik: &SigningKey) -> Result<Vec<u8>, WriteError> {
    // Every field is named, so that a new one stops the build.
    let Contents {
        account,
        install,
        version,
        expires,
        keys:
            Keys {
                cert,
                mek_pub: MekPub { suite, key },
                push_pubs,
                device_list_hash,
            },
    } = contents;
    if cert.is_empty() {
        return Err(WriteError::EmptyCert);
    }
    if key.len() != suite.public_key_len() {
        return Err(WriteError::MekPubLength);
    }
    if expires.subsec_nanos() != 0 {
        return Err(WriteError::ExpiresNotWhole);
    }
    let mut bytes = Vec::new();
    fields::write(
        KEYBUNDLE,
        &[
            Value::Id(account),
            Value::U64(*version),
            Value::Bytes(cert),
            Value::Structure(&[
                Value::Bytes(&(*suite as u16).to_be_bytes()),
                Value::Bytes(key),
            ]),
            Value::Bytes(push_pubs),
            Value::Bytes(device_list_hash),
            Value::U64(expires.as_secs()),
            Value::Id(install),
        ],
        &mut bytes,
    );
    if bytes.len() + SIGNATURE_LEN > BUDGET.bytes {
        return Err(WriteError::TooLarge);
    }
    let signature = ed25519::sign(KEYBUNDLE, aik, &bytes).map_err(|_| WriteError::NotSigned)?;
    bytes.extend_from_slice(&signature);
    Ok(bytes)
}
