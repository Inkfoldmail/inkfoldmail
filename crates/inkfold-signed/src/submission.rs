//! Signed outbound submission statements (SCR-108, decision 6).
//! For disposable test keys only. Not reviewed by a human cryptographer.

use crate::ed25519::{self, SIGNATURE_LEN, SigningKey};
use crate::fields::{self, Budget, Value};
use crate::labels::{SUBMISSION_KEY_SIG, SUBMISSION_SIG};

/// Largest signed part, including the label.
pub const MAX_SIGNED: usize = 26_700;
/// Largest statement, including the signature.
pub const MAX_LEN: usize = MAX_SIGNED + SIGNATURE_LEN;
const MAX_RECIPIENTS: usize = 100;
const OUTER_FIELDS: usize = 10;
const MAX_ADDRESS: usize = 254;
const MAX_DEVICES: usize = 16;
const MAX_REVOKED: usize = 256;

/// Maximum byte and field budget for one statement.
pub const BUDGET: Budget = Budget {
    bytes: MAX_LEN,
    fields: OUTER_FIELDS + MAX_RECIPIENTS,
};

/// One current, eligible device from the caller's validated outer-account view.
pub struct Device<'a> {
    pub id: &'a [u8; 16],
    pub public: &'a [u8; 32],
}

/// The already validated device view for the outer frame account.
pub struct Devices<'a> {
    pub current: &'a [Device<'a>],
    pub revoked: &'a [[u8; 16]],
}

/// Typed statement fields in their signed order.
#[derive(PartialEq, Eq)]
pub struct Statement<'a> {
    pub account_uuid: &'a [u8; 16],
    pub device_id: &'a [u8; 16],
    pub submission_id: &'a [u8; 16],
    pub key_id: &'a [u8; 32],
    pub hold_until: u64,
    /// None denotes a verified empty envelope sender for the caller's later diagnostic.
    pub envelope_from: Option<&'a str>,
    pub recipients: Vec<&'a str>,
    pub message_hash: &'a [u8; 32],
    pub needs_smtputf8: bool,
    pub install_id: &'a [u8; 16],
}

/// Refusal stages. None carries statement data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Length,
    Structure(fields::Refusal),
    DeviceView,
    UnknownDevice,
    RevokedDevice,
    NotSigned,
    Semantic(fields::Refusal),
}

fn check_addresses(recipients: &[&str]) -> Result<(), fields::Refusal> {
    if recipients.is_empty() || recipients.len() > MAX_RECIPIENTS {
        return Err(fields::Refusal::UnknownValue);
    }
    for (at, recipient) in recipients.iter().enumerate() {
        if recipient.is_empty() || recipient.len() > MAX_ADDRESS {
            return Err(fields::Refusal::WrongWidth);
        }
        if recipients[..at].contains(recipient) {
            return Err(fields::Refusal::UnknownValue);
        }
    }
    Ok(())
}

/// Encodes and signs one statement, preserving the recipient positions.
/// # Errors
/// Invalid sender or recipient fields, or a refusal from the signing API.
pub fn write(statement: &Statement<'_>, key: &SigningKey) -> Result<Vec<u8>, Refusal> {
    let from = statement
        .envelope_from
        .filter(|from| !from.is_empty() && from.len() <= MAX_ADDRESS)
        .ok_or(Refusal::Semantic(fields::Refusal::WrongWidth))?;
    check_addresses(&statement.recipients).map_err(Refusal::Semantic)?;
    let recipients: Vec<_> = statement
        .recipients
        .iter()
        .copied()
        .map(Value::Text)
        .collect();
    let flag = [u8::from(statement.needs_smtputf8)];
    let mut bytes = Vec::new();
    fields::write(
        SUBMISSION_SIG,
        &[
            Value::Id(statement.account_uuid),
            Value::Id(statement.device_id),
            Value::Id(statement.submission_id),
            Value::Bytes(statement.key_id),
            Value::U64(statement.hold_until),
            Value::Text(from),
            Value::List(&recipients),
            Value::Bytes(statement.message_hash),
            Value::Bytes(&flag),
            Value::Id(statement.install_id),
        ],
        &mut bytes,
    );
    let signature = ed25519::sign(SUBMISSION_SIG, key, &bytes).map_err(|_| Refusal::NotSigned)?;
    bytes.extend_from_slice(&signature);
    Ok(bytes)
}

/// Reads a statement against the caller's bounded, validated outer-account device view.
/// The scan uses only the device ID for lookup. Typed fields are decoded after strict verification.
/// Charges the whole statement after the length, label and byte-budget checks, then each field prefix read.
/// # Errors
/// Structural framing and budget failures, unusable device view or lookup, failed verification, or invalid signed fields.
pub fn read<'a>(
    input: &'a [u8],
    devices: &Devices<'_>,
    budget: &mut Budget,
) -> Result<Statement<'a>, Refusal> {
    let (signed, signature) = input
        .split_last_chunk::<SIGNATURE_LEN>()
        .filter(|(signed, _)| signed.len() <= MAX_SIGNED)
        .ok_or(Refusal::Length)?;
    if !signed.starts_with(SUBMISSION_SIG.as_bytes())
        || signed.starts_with(SUBMISSION_KEY_SIG.as_bytes())
    {
        return Err(Refusal::Structure(fields::Refusal::WrongLabel));
    }
    let available_fields = budget.fields.min(BUDGET.fields);
    budget.bytes = budget
        .bytes
        .checked_sub(input.len())
        .ok_or(Refusal::Structure(fields::Refusal::OverBudget))?;
    let mut scan = Budget {
        bytes: signed.len(),
        fields: available_fields,
    };
    let mut scan_result = || -> Result<_, fields::Refusal> {
        let parts: [fields::Field<'_>; OUTER_FIELDS] =
            fields::read(SUBMISSION_SIG, signed, &mut scan)?;
        let recipients = parts[6].list(&mut scan)?;
        let device = parts[1].array::<16>()?;
        if parts[5].bytes().len() > MAX_ADDRESS {
            return Err(fields::Refusal::WrongWidth);
        }
        Ok((parts, recipients, device))
    };
    let parsed = scan_result().map_err(Refusal::Structure);
    budget.fields -= available_fields - scan.fields;
    let (parts, recipients, device) = parsed?;

    if devices.current.len() > MAX_DEVICES || devices.revoked.len() > MAX_REVOKED {
        return Err(Refusal::DeviceView);
    }
    if devices.revoked.contains(device) {
        return Err(Refusal::RevokedDevice);
    }
    let current = devices
        .current
        .iter()
        .find(|entry| entry.id == device)
        .ok_or(Refusal::UnknownDevice)?;
    ed25519::verify(SUBMISSION_SIG, current.public, signed, signature)
        .map_err(|_| Refusal::NotSigned)?;

    decode(parts, recipients).map_err(Refusal::Semantic)
}

fn decode<'a>(
    [
        account,
        device,
        submission,
        key,
        hold,
        from,
        _,
        hash,
        flag,
        install,
    ]: [fields::Field<'a>; OUTER_FIELDS],
    recipients: Vec<fields::Field<'a>>,
) -> Result<Statement<'a>, fields::Refusal> {
    let needs_smtputf8 = match flag.array::<1>()? {
        [0] => false,
        [1] => true,
        _ => return Err(fields::Refusal::UnknownValue),
    };
    let from = from.text()?;
    let recipients: Vec<_> = recipients
        .into_iter()
        .map(fields::Field::text)
        .collect::<Result<_, _>>()?;
    check_addresses(&recipients)?;
    Ok(Statement {
        account_uuid: account.array()?,
        device_id: device.array()?,
        submission_id: submission.array()?,
        key_id: key.array()?,
        hold_until: hold.u64()?,
        envelope_from: (!from.is_empty()).then_some(from),
        recipients,
        message_hash: hash.array()?,
        needs_smtputf8,
        install_id: install.array()?,
    })
}

#[cfg(test)]
mod tests;
