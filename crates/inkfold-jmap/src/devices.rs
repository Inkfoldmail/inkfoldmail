//! The private test-install device methods (T47b4a and T47b4b).

use std::collections::{BTreeMap, BTreeSet};

use inkfold_store::Edit;

use inkfold_wire::{
    Answer, Arguments, Bytes, DeviceGet, DeviceGetAnswer, DeviceId, DeviceObject,
    DeviceProperty as Property, DeviceSet, DeviceSetAnswer, Given, MethodErrorType, SetError,
    SetErrorName, UnsignedInt, Updated,
};

use crate::{Ready, store_failed};

const MAX_ANSWER: usize = 8_388_608;

/// Prepares the read. The vault supplies the caller's sorted device index rows,
/// including revoked devices, and the account handle comes from the checked door.
///
/// # Errors
/// Returns `invalidArguments` if the request has the wrong shape. The prepared
/// reader may also refuse a failed read or an oversized answer.
pub fn device_get(
    args: Arguments,
    index: impl FnOnce() -> Result<Vec<([u8; 16], bool)>, MethodErrorType> + 'static,
) -> Result<Ready, MethodErrorType> {
    let DeviceGet {
        account_id,
        ids,
        properties,
    } = args
        .into_type()
        .map_err(|_| MethodErrorType::InvalidArguments)?;
    let [with_name, with_created, with_revoked, with_cert] = [
        Property::EncName,
        Property::Created,
        Property::Revoked,
        Property::Cert,
    ]
    .map(|property| match &properties {
        Given::Value(asked) => asked.contains(&property),
        Given::Absent | Given::Null => true,
    });

    Ok(Box::new(move |handle| {
        let failure = |_| MethodErrorType::ServerFail;
        let index = index()?;
        let stored = handle.devices().map_err(store_failed)?;
        let all = ids.is_none();
        let mut absent: BTreeSet<_> = ids.into_iter().flatten().collect();
        let mut answer = DeviceGetAnswer {
            account_id,
            list: Vec::new(),
            not_found: Vec::new(),
        };
        let mut written = Answer::of(&answer).map_err(failure)?.written();

        for device in stored {
            let id = DeviceId(device.id);
            let Ok(row) = index.binary_search_by_key(&device.id, |&(id, _)| id) else {
                continue;
            };
            if !all && !absent.remove(&id) {
                continue;
            }
            let enc_name = match (with_name, device.name_enc) {
                (false, _) => Given::Absent,
                (true, None) => Given::Null,
                (true, Some(name)) => Given::Value(
                    Bytes(name)
                        .try_into()
                        .map_err(|_| MethodErrorType::ServerFail)?,
                ),
            };
            let created = with_created
                .then(|| {
                    u64::try_from(device.created)
                        .ok()
                        .and_then(|time| UnsignedInt::try_from(time).ok())
                        .ok_or(MethodErrorType::ServerFail)
                })
                .transpose()?;
            let object = DeviceObject {
                id,
                enc_name,
                created,
                revoked: with_revoked.then_some(index[row].1),
                cert: if with_cert {
                    Given::Null
                } else {
                    Given::Absent
                },
            };
            // The empty object already accounts for both list brackets. Each
            // additional row uses its compact JSON bytes and, after the first, a comma.
            written += Answer::of(&object).map_err(failure)?.written()
                + usize::from(!answer.list.is_empty());
            within_limit(written)?;
            answer.list.push(object);
        }
        answer.not_found.extend(absent);
        let answer = Answer::of(&answer).map_err(failure)?;
        within_limit(answer.written())?;
        Ok(answer)
    }))
}

/// Prepares a batch change to the names of the caller's stored devices.
///
/// # Errors
/// Returns `invalidArguments` for malformed input. The prepared writer
/// reports a store error or failure to write the answer.
pub fn device_set(args: Arguments) -> Result<Ready, MethodErrorType> {
    let DeviceSet { account_id, update } = args
        .into_type()
        .map_err(|_| MethodErrorType::InvalidArguments)?;

    Ok(Box::new(move |handle| {
        let patches: BTreeMap<_, _> = update
            .iter()
            .map(|(id, patch)| {
                let change = match &patch.enc_name {
                    Given::Absent => Edit::Keep,
                    Given::Null => Edit::Clear,
                    Given::Value(name) => Edit::Set(name.get()),
                };
                (id.0, change)
            })
            .collect();
        handle
            .rename_devices(&patches, |outcomes| {
                let mut answer = DeviceSetAnswer {
                    account_id,
                    updated: BTreeMap::new(),
                    not_updated: BTreeMap::new(),
                };
                for (&id, outcome) in update.keys().zip(outcomes) {
                    if outcome.is_ok() {
                        answer.updated.insert(id, Updated::AsAsked);
                    } else {
                        answer
                            .not_updated
                            .insert(id, SetError::Only(SetErrorName::NotFound));
                    }
                }
                Answer::of(&answer).ok()
            })
            .map_err(store_failed)?
            .ok_or(MethodErrorType::ServerFail)
    }))
}

fn within_limit(written: usize) -> Result<(), MethodErrorType> {
    if written > MAX_ANSWER {
        return Err(MethodErrorType::RequestTooLarge);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_complete_size_limit_includes_equality() {
        assert_eq!(within_limit(MAX_ANSWER), Ok(()));
        assert_eq!(
            within_limit(MAX_ANSWER + 1),
            Err(MethodErrorType::RequestTooLarge)
        );
    }
}
