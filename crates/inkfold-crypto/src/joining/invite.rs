//! The install descriptor and the enrolment binding (SCR-070, decisions 2 and 6).

use super::{Error, charge, malformed, read, read_charged, sign};
use crate::ed25519::SigningKey;
use crate::fields::{Budget, Value};
use crate::labels::{ENROLMENT_BINDING, INSTALL_DESCRIPTOR};

/// The longest descriptor that is read, its signature included. The limits of its fields keep a written one far below.
pub const MAX_DESCRIPTOR_LEN: usize = 1024;

const MAX_NAME_LEN: usize = 64;
const MAX_HOST_LEN: usize = 253;
const SCHEME: &str = "https://";
const DEFAULT_PORT: u16 = 443;

/// The access mode of an install (spec B5.11).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Tailnet,
    Public,
}

impl Mode {
    /// The name in the descriptor and in the text of an invite or a link.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Tailnet => "tailnet",
            Self::Public => "public",
        }
    }
}

/// What an install says of itself, signed with its identity key and served as stored bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Descriptor<'a> {
    pub install_id: [u8; 16],
    /// 1 to 64 bytes without a control character.
    pub name: &'a str,
    /// The base address, as [`base_address`] writes it.
    pub base: &'a str,
    pub mode: Mode,
    /// The fingerprint of the owner roster in force.
    pub roster_fingerprint: [u8; 32],
    /// Seconds since 1970.
    pub created: u64,
}

/// The one spelling of a base address: `https://`, the host, and `:` with the port unless that is 443.
///
/// # Errors
///
/// [`Error::Refused`] for port 0, and for a host that the text of an invite may not have (SCR-101, point 3). It has 1 to
/// 253 characters, small ASCII letters, digits, `.` and `-`; no part of it is empty, and the last is not all digits. So
/// it is a name and no address. Nothing is turned into small letters.
pub fn base_address(host: &str, port: u16) -> Result<String, Error> {
    if !is_host(host) || port == 0 {
        return Err(Error::Refused);
    }
    Ok(if port == DEFAULT_PORT {
        format!("{SCHEME}{host}")
    } else {
        format!("{SCHEME}{host}:{port}")
    })
}

fn is_host(text: &str) -> bool {
    let of_a_part = |byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-');
    let is_number = |part: &str| part.bytes().all(|byte| byte.is_ascii_digit());
    text.len() <= MAX_HOST_LEN
        && text
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(of_a_part))
        && !text.rsplit('.').next().is_some_and(is_number)
}

/// Whether the text is what [`base_address`] writes for the host and the port in it.
fn is_base_address(text: &str) -> bool {
    let Some(rest) = text.strip_prefix(SCHEME) else {
        return false;
    };
    let (host, port) = match rest.split_once(':') {
        Some((host, port)) => (host, port.parse()),
        None => (rest, Ok(DEFAULT_PORT)),
    };
    port.is_ok_and(|port| base_address(host, port).is_ok_and(|written| written == text))
}

fn is_name(text: &str) -> bool {
    (1..=MAX_NAME_LEN).contains(&text.len()) && !text.contains(char::is_control)
}

/// Writes a descriptor and signs it with the install's identity key.
///
/// # Errors
///
/// [`Error::Refused`] for a name or a base address that [`read_descriptor`] would refuse. Then
/// [`Error::Failed`], which cannot happen.
pub fn sign_descriptor(
    descriptor: &Descriptor<'_>,
    identity: &SigningKey,
) -> Result<Vec<u8>, Error> {
    // Every field is named, so that a new one stops the build.
    let Descriptor {
        install_id,
        name,
        base,
        mode,
        roster_fingerprint,
        created,
    } = descriptor;
    if !is_name(name) || !is_base_address(base) {
        return Err(Error::Refused);
    }
    let object = [
        Value::Id(install_id),
        Value::Text(name),
        Value::Text(base),
        Value::Text(mode.name()),
        Value::Bytes(roster_fingerprint),
        Value::U64(*created),
    ];
    sign(INSTALL_DESCRIPTOR, &object, identity)
}

/// Reads a descriptor that `identity_pub`, the `iid` of the invite, has signed. `budget` pays for its bytes and 6 fields.
///
/// It does not compare the content with the invite. The caller does: `install_id`, `mode`, `roster_fingerprint`, and
/// `base` with [`base_address`] of the invite's host and port.
///
/// # Errors
///
/// [`Error::OverBudget`]; then [`Error::Malformed`], also for more than [`MAX_DESCRIPTOR_LEN`] bytes, whoever signed
/// them; then [`Error::NotSigned`].
pub fn read_descriptor<'a>(
    object: &'a [u8],
    identity_pub: &[u8; 32],
    budget: &mut Budget,
) -> Result<Descriptor<'a>, Error> {
    charge(object, 6, budget)?;
    if !object.starts_with(INSTALL_DESCRIPTOR.as_bytes()) || object.len() > MAX_DESCRIPTOR_LEN {
        return Err(Error::Malformed);
    }
    let (_, [install_id, name, base, mode, roster_fingerprint, created]) =
        read_charged(INSTALL_DESCRIPTOR, object, identity_pub)?;
    let name = name.text().map_err(malformed)?;
    let base = base.text().map_err(malformed)?;
    let mode = [Mode::Tailnet, Mode::Public]
        .into_iter()
        .find(|known| known.name().as_bytes() == mode.bytes())
        .ok_or(Error::Malformed)?;
    if !is_name(name) || !is_base_address(base) {
        return Err(Error::Malformed);
    }
    Ok(Descriptor {
        install_id: *install_id.array().map_err(malformed)?,
        name,
        base,
        mode,
        roster_fingerprint: *roster_fingerprint.array().map_err(malformed)?,
        created: created.u64().map_err(malformed)?,
    })
}

/// What ties a member's first keys to the invite: the first link of the chain that the edge will pin.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct EnrolmentBinding {
    pub install_id: [u8; 16],
    pub account_uuid: [u8; 16],
    /// The public half of the account's identity key.
    pub aik_pub: [u8; 32],
    /// The public half of `recovery/reset`, not of `recovery/sig`.
    pub recovery_pub: [u8; 32],
    /// Seconds since 1970.
    pub created: u64,
}

/// Writes an enrolment binding, 244 bytes, and signs it with the invite's key.
///
/// # Errors
///
/// [`Error::Failed`], which cannot happen.
pub fn sign_binding(binding: &EnrolmentBinding, invite: &SigningKey) -> Result<Vec<u8>, Error> {
    let EnrolmentBinding {
        install_id,
        account_uuid,
        aik_pub,
        recovery_pub,
        created,
    } = binding;
    let object = [
        Value::Id(install_id),
        Value::Id(account_uuid),
        Value::Bytes(aik_pub),
        Value::Bytes(recovery_pub),
        Value::U64(*created),
    ];
    sign(ENROLMENT_BINDING, &object, invite)
}

/// Reads an enrolment binding that the invite's key has signed. `budget` pays for its 244 bytes and 5 fields. The caller
/// compares the content with what it expects.
///
/// # Errors
///
/// [`Error::OverBudget`], [`Error::Malformed`] or [`Error::NotSigned`].
pub fn read_binding(
    object: &[u8],
    invite_pub: &[u8; 32],
    budget: &mut Budget,
) -> Result<EnrolmentBinding, Error> {
    let (_, [install_id, account_uuid, aik_pub, recovery_pub, created]) =
        read(ENROLMENT_BINDING, object, invite_pub, budget)?;
    Ok(EnrolmentBinding {
        install_id: *install_id.array().map_err(malformed)?,
        account_uuid: *account_uuid.array().map_err(malformed)?,
        aik_pub: *aik_pub.array().map_err(malformed)?,
        recovery_pub: *recovery_pub.array().map_err(malformed)?,
        created: created.u64().map_err(malformed)?,
    })
}
