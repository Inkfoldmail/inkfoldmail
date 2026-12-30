//! The signed device list (SCR-069): its bytes, `label ‖ LP(field 1) ‖ … ‖ LP(field 4) ‖ signature`, how one list may
//! follow another, and the hash that a `KeyBundle` holds of it.
//!
//! Not reviewed by a cryptographer. For disposable test keys only (SCR-069).
//!
//! No type here that holds a list derives `Debug`: it has the ids and the keys of a member's devices.

use core::fmt;

use inkfold_crypto::ed25519::{self, SIGNATURE_LEN, SigningKey};
use inkfold_crypto::fields::{self, Field, Refusal, Value};
use inkfold_crypto::labels::DEVICE_LIST;
use sha2::{Digest, Sha256};

use crate::{AikPublic, Budget, ReadError};

const MAX_DEVICES: usize = 16;
const MAX_REVOKED: usize = 256;

/// What the caller gives [`read`] for one list: the largest there is, 16 devices and 256 revoked ids. No larger one is
/// written or accepted, whatever budget a reader gets.
pub const BUDGET: Budget = Budget {
    bytes: 7_846,
    // The four, one and its four parts for each device, one for each revoked id.
    fields: 4 + 5 * MAX_DEVICES + MAX_REVOKED,
};

/// What a device is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// An installed app or the command-line client.
    App,
    /// The one key with which a web session that forgets signs what it sends (SCR-082, 1.8).
    WebDevice,
    /// A browser that an app has confirmed, with a key of its own (SCR-082, 1.10).
    RememberedBrowser,
}

impl Kind {
    fn byte(self) -> &'static [u8; 1] {
        match self {
            Self::App => &[1],
            Self::WebDevice => &[2],
            Self::RememberedBrowser => &[3],
        }
    }

    fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::App),
            2 => Some(Self::WebDevice),
            3 => Some(Self::RememberedBrowser),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Device {
    pub id: [u8; 16],
    /// The Ed25519 key with which the device signs its proofs. It may still be no valid key.
    pub public: [u8; 32],
    /// Seconds since 1970, by the clock of the device that signed. It is shown to the member and decides nothing.
    pub added: u64,
    pub kind: Kind,
}

/// What a list says.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceList {
    /// 1 or more.
    pub version: u64,
    /// 1 to 16, by strictly rising `id`: at least one app and at most one web device.
    pub devices: Vec<Device>,
    /// 0 to 256 ids, strictly rising, none of them in `devices`.
    pub revoked: Vec<[u8; 16]>,
    /// The install that the list is for. The caller compares it ([`read`]).
    pub install: [u8; 16],
}

/// Why no list was written. None carries data (INV-7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteError {
    /// `version` is 0.
    VersionZero,
    /// There is no device, or there are more than 16.
    DeviceCount,
    /// There are more than 256 revoked ids. The list then records none of the ids of this revoke, and the caller
    /// revokes all of them at the vault, which needs no list (SCR-069, decision 6).
    RevokedFull,
    /// The ids of `devices` or of `revoked` do not rise strictly.
    NotRising,
    /// An id stands in `devices` and in `revoked`.
    InBothLists,
    /// No device is an app.
    NoApp,
    /// More than one device is a web device.
    WebDevices,
    /// The signature could not be made. It cannot happen: the bytes start with the label.
    NotSigned,
}

impl fmt::Display for WriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::VersionZero => "the version is zero",
            Self::DeviceCount => "a device list has 1 to 16 devices",
            Self::RevokedFull => "the device list has no room for more revoked ids",
            Self::NotRising => "the ids are not in strictly rising order",
            Self::InBothLists => "a revoked id is also a device",
            Self::NoApp => "no device is an app",
            Self::WebDevices => "there is more than one web device",
            Self::NotSigned => "the device list could not be signed",
        })
    }
}

impl core::error::Error for WriteError {}

/// The rules of SCR-069, decision 1, that no width carries. The writer and the reader share them.
fn check(list: &DeviceList) -> Result<(), WriteError> {
    let DeviceList {
        version,
        devices,
        revoked,
        install: _,
    } = list;
    let of_kind = |kind| devices.iter().filter(|device| device.kind == kind).count();
    if *version == 0 {
        Err(WriteError::VersionZero)
    } else if devices.is_empty() || devices.len() > MAX_DEVICES {
        Err(WriteError::DeviceCount)
    } else if revoked.len() > MAX_REVOKED {
        Err(WriteError::RevokedFull)
    } else if !devices.is_sorted_by(|a, b| a.id < b.id) || !revoked.is_sorted_by(|a, b| a < b) {
        Err(WriteError::NotRising)
    } else if devices.iter().any(|device| revoked.contains(&device.id)) {
        Err(WriteError::InBothLists)
    } else if of_kind(Kind::App) == 0 {
        Err(WriteError::NoApp)
    } else if of_kind(Kind::WebDevice) > 1 {
        Err(WriteError::WebDevices)
    } else {
        Ok(())
    }
}

/// Writes a list and signs it with the account's AIK. It sorts nothing and leaves nothing out.
///
/// # Errors
///
/// Any [`WriteError`]. What it refuses, [`read`] would refuse too.
pub fn sign(list: &DeviceList, aik: &SigningKey) -> Result<Vec<u8>, WriteError> {
    check(list)?;
    let items: Vec<_> = list
        .devices
        .iter()
        .map(|device| {
            [
                Value::Id(&device.id),
                Value::Bytes(&device.public),
                Value::U64(device.added),
                Value::Bytes(device.kind.byte()),
            ]
        })
        .collect();
    let devices: Vec<_> = items.iter().map(|item| Value::Structure(item)).collect();
    let revoked: Vec<_> = list.revoked.iter().map(Value::Id).collect();
    let mut bytes = Vec::new();
    fields::write(
        DEVICE_LIST,
        &[
            Value::U64(list.version),
            Value::List(&devices),
            Value::List(&revoked),
            Value::Id(&list.install),
        ],
        &mut bytes,
    );
    let signature = ed25519::sign(DEVICE_LIST, aik, &bytes).map_err(|_| WriteError::NotSigned)?;
    bytes.extend_from_slice(&signature);
    Ok(bytes)
}

/// A list whose signature and form hold. Only [`read`] makes one.
pub struct SignedList<'a> {
    signed_part: &'a [u8],
    list: DeviceList,
}

impl<'a> SignedList<'a> {
    #[must_use]
    pub fn list(&self) -> &DeviceList {
        &self.list
    }

    /// The bytes as received, label included, without the signature.
    #[must_use]
    pub fn signed_part(&self) -> &'a [u8] {
        self.signed_part
    }

    /// The `device_list_hash` of a `KeyBundle` (SCR-069, decision 4): the SHA-256 of the signed part.
    #[must_use]
    pub fn hash(&self) -> [u8; 32] {
        Sha256::digest(self.signed_part).into()
    }
}

/// Reads a list that `aik`, which the caller already trusts, has signed.
///
/// It does **not** check the install. The caller refuses a list for another install than its own, and after that asks
/// [`may_follow`] if it holds a list already.
///
/// The budget is charged once, before anything is read: the whole input and the fields of [`BUDGET`]. It stays charged
/// after a later refusal, and [`ReadError::OverBudget`] takes nothing.
///
/// # Errors
///
/// The first that applies (SCR-069, decision 2): [`ReadError::OverBudget`]; [`ReadError::Malformed`] for another
/// label, no room for a signature or more bytes than [`BUDGET`] has; [`ReadError::NotSigned`], also for a key that
/// cannot be used; [`ReadError::Malformed`] for all else.
pub fn read<'a>(
    aik: &AikPublic,
    signed: &'a [u8],
    budget: &mut Budget,
) -> Result<SignedList<'a>, ReadError> {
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
    // It compares the label before the signature.
    ed25519::verify(DEVICE_LIST, &aik.0, signed_part, signature).map_err(
        |refusal| match refusal {
            ed25519::Refusal::WrongLabel => ReadError::Malformed,
            ed25519::Refusal::NotSigned => ReadError::NotSigned,
        },
    )?;
    let list = contents(signed_part).map_err(|_| ReadError::Malformed)?;
    check(&list).map_err(|_| ReadError::Malformed)?;
    Ok(SignedList { signed_part, list })
}

/// The fields of a signed part whose signature holds. [`check`] is still to come.
fn contents(signed_part: &[u8]) -> Result<DeviceList, Refusal> {
    let mut budget = fields::Budget {
        bytes: signed_part.len(),
        fields: BUDGET.fields,
    };
    let [version, devices, revoked, install] = fields::read(DEVICE_LIST, signed_part, &mut budget)?;
    let devices = devices.list(&mut budget)?;
    let revoked = revoked.list(&mut budget)?;
    Ok(DeviceList {
        version: version.u64()?,
        devices: devices
            .into_iter()
            .map(|item| device(item, &mut budget))
            .collect::<Result<_, _>>()?,
        revoked: revoked
            .into_iter()
            .map(|id| id.array().copied())
            .collect::<Result<_, _>>()?,
        install: *install.array()?,
    })
}

fn device(item: Field<'_>, budget: &mut fields::Budget) -> Result<Device, Refusal> {
    let [id, public, added, kind] = item.structure(budget)?;
    let [kind] = *kind.array()?;
    Ok(Device {
        id: *id.array()?,
        public: *public.array()?,
        added: added.u64()?,
        kind: Kind::from_byte(kind).ok_or(Refusal::UnknownValue)?,
    })
}

/// What a list is to the one that the reader holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// It is accepted and takes the place of the old one.
    Follows,
    /// The same signed part again. It is accepted and changes nothing.
    Same,
    /// Its version is lower. It is refused.
    Older,
    /// A device or a revoked id of the old list is gone, or a device has another key, `added` or `kind`. It is refused.
    Dropped,
    /// The same version with another signed part. It is refused and the member is warned. That is the one way in which
    /// a vault that showed an old list after a recovery is noticed, so an app never explains it away.
    Fork,
}

/// May `new` take the place of `old` (SCR-069, decision 3)? Both were read under the same AIK and are for the caller's
/// own install.
#[must_use]
pub fn may_follow(old: &SignedList<'_>, new: &SignedList<'_>) -> Step {
    if old.signed_part == new.signed_part {
        return Step::Same;
    }
    let (old, new) = (&old.list, &new.list);
    if new.version < old.version {
        return Step::Older;
    }
    if new.version == old.version {
        return Step::Fork;
    }
    let kept = old.revoked.iter().all(|id| new.revoked.contains(id))
        && old
            .devices
            .iter()
            .all(|device| new.devices.contains(device) || new.revoked.contains(&device.id));
    if kept { Step::Follows } else { Step::Dropped }
}
