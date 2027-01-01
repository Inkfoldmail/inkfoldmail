//! `Quota/get`, `Key/get` and `Key/set` (SCR-061 sections 8 and 9, SCR-081).
//!
//! The handler gets the handle of the caller's own account and opens nothing (INV-11). Nothing is logged (INV-7).

use std::collections::{BTreeMap, BTreeSet};

use inkfold_store::{AccountHandle, Keys, KeysNow, KeysPatch, Usage};
use inkfold_wire::{
    Answer, Arguments, Bytes, BytesBetween, FixedBytes, Given, KeyGet, KeyGetAnswer, KeyHashes,
    KeyObject, KeyPatch, KeyProperty, KeySet, KeySetAnswer, MethodErrorType, QuotaGet,
    QuotaGetAnswer, QuotaObject, QuotaProperty, SetError, SetErrorName, Singleton, UnsignedInt,
    Updated,
};

use sha2::{Digest, Sha256};

use crate::{Ready, store_failed};

pub(crate) fn get(args: Arguments) -> Result<Ready, MethodErrorType> {
    let QuotaGet {
        account_id,
        ids,
        properties,
    } = args
        .into_type()
        .map_err(|_| MethodErrorType::InvalidArguments)?;
    let [with_used, with_limit] =
        [QuotaProperty::Used, QuotaProperty::HardLimit].map(|property| match &properties {
            Given::Value(asked) => asked.contains(&property),
            Given::Absent | Given::Null => true,
        });
    Ok(Box::new(move |handle| {
        let usage = handle.usage().map_err(store_failed)?;
        // `ids: null` is all of them, and there is one.
        let mut asked: BTreeSet<_> = ids.iter().flatten().cloned().collect();
        let asked_before = asked.len();
        asked.retain(|id| id.to_text() != Singleton.to_text());
        let list = (ids.is_none() || asked.len() < asked_before)
            .then(|| object(&usage, with_used, with_limit))
            .transpose()?;
        Answer::of(&QuotaGetAnswer {
            account_id,
            list: list.into_iter().collect(),
            not_found: asked.into_iter().collect(),
        })
        .map_err(|_| MethodErrorType::ServerFail)
    }))
}

/// A stored number is turned into its type only if its member goes into the answer.
fn object(
    usage: &Usage,
    with_used: bool,
    with_limit: bool,
) -> Result<QuotaObject, MethodErrorType> {
    Ok(QuotaObject {
        id: Singleton,
        used: with_used.then(|| number(usage.used)).transpose()?,
        hard_limit: with_limit.then(|| number(usage.limit)).transpose()?,
    })
}

/// A stored number on the wire. One that has no form there is a fault of ours.
fn number(stored: i64) -> Result<UnsignedInt, MethodErrorType> {
    u64::try_from(stored)
        .ok()
        .and_then(|stored| UnsignedInt::try_from(stored).ok())
        .ok_or(MethodErrorType::ServerFail)
}

/// Prepares a read of the caller's account and, if selected, the latest submission key.
///
/// # Errors
/// `invalidArguments` for a malformed request. The prepared handler returns a method error
/// if a needed read fails or a selected value has no wire representation.
pub fn key_get(
    args: Arguments,
    newest: impl FnOnce() -> Result<Option<Vec<u8>>, MethodErrorType> + 'static,
) -> Result<Ready, MethodErrorType> {
    let KeyGet {
        account_id,
        ids,
        properties,
    } = args
        .into_type()
        .map_err(|_| MethodErrorType::InvalidArguments)?;
    let mut not_found: BTreeSet<_> = ids.iter().flatten().cloned().collect();
    let count = not_found.len();
    not_found.retain(|id| id.to_text() != Singleton.to_text());
    let selected = ids.is_none() || not_found.len() < count;

    Ok(Box::new(move |handle| {
        let list = selected
            .then(|| {
                let keys = handle.keys().map_err(store_failed)?;
                key_object(keys, &properties, newest)
            })
            .transpose()?;
        Answer::of(&KeyGetAnswer {
            account_id,
            list: list.into_iter().collect(),
            not_found: not_found.into_iter().collect(),
        })
        .map_err(|_| MethodErrorType::ServerFail)
    }))
}

/// Prepares the enrolled caller's write using the login origin established by the vault.
///
/// # Errors
/// Malformed arguments are refused before the prepared transaction runs. The transaction
/// can refuse mismatched state, forbidden properties and store or serialization errors.
pub fn key_set(args: Arguments, from_login: bool) -> Result<Ready, MethodErrorType> {
    let ready = key_set_with_completion(args, from_login)?;
    Ok(Box::new(move |handle| {
        ready(handle).map(|answer| answer.reply)
    }))
}

/// A prepared Key/set with a separate confirmed publication result.
pub type KeySetReady = Box<dyn FnOnce(&AccountHandle) -> Result<KeySetCompleted, MethodErrorType>>;

/// The method reply and exact bundle bytes from a confirmed commit, if any.
pub struct KeySetCompleted {
    pub reply: Answer,
    pub bundle: Option<Vec<u8>>,
}

/// Prepares Key/set with a completion for the vault to consume after the store returns.
///
/// # Errors
/// The same argument and transaction errors as [`key_set`].
pub fn key_set_with_completion(
    args: Arguments,
    from_login: bool,
) -> Result<KeySetReady, MethodErrorType> {
    let KeySet {
        account_id,
        if_unchanged,
        update,
    } = args
        .into_type()
        .map_err(|_| MethodErrorType::InvalidArguments)?;

    Ok(Box::new(move |handle| {
        let mut answer = KeySetAnswer {
            account_id,
            updated: BTreeMap::new(),
            not_updated: BTreeMap::new(),
        };
        let Some((id, patch)) = update.into_iter().next() else {
            return key_set_answer(&answer).map(|reply| KeySetCompleted {
                reply,
                bundle: None,
            });
        };
        let stored = KeysPatch {
            key_bundle: patch.key_bundle.as_ref().map(BytesBetween::get),
            signed_device_list: patch.signed_device_list.as_ref().map(BytesBetween::get),
            wrapped_openpgp: patch.wrapped_openpgp.as_ref().map(BytesBetween::get),
        };
        let mut refused = Err(MethodErrorType::ServerFail);
        let written = handle
            .set_keys(&stored, |now| {
                if !hashes_match(&if_unchanged, &now.keys) {
                    refused = Err(MethodErrorType::StateMismatch);
                    return None;
                }
                if let Some(error) = key_patch_refusal(now, &patch, from_login, &id.to_text()) {
                    answer.not_updated.insert(id, error);
                    refused = key_set_answer(&answer);
                    return None;
                }
                answer.updated.insert(Singleton, Updated::AsAsked);
                key_set_answer(&answer).ok()
            })
            .map_err(store_failed)?;
        match written {
            Some(reply) => Ok(KeySetCompleted {
                reply,
                bundle: stored.key_bundle.map(<[u8]>::to_vec),
            }),
            None => refused.map(|reply| KeySetCompleted {
                reply,
                bundle: None,
            }),
        }
    }))
}

fn key_set_answer(answer: &KeySetAnswer) -> Result<Answer, MethodErrorType> {
    Answer::of(answer).map_err(|_| MethodErrorType::ServerFail)
}

fn hashes_match(expected: &KeyHashes, keys: &Keys) -> bool {
    [
        (&expected.key_bundle, keys.key_bundle.as_deref()),
        (
            &expected.signed_device_list,
            Some(keys.signed_device_list.as_slice()),
        ),
        (&expected.wrapped_arks, Some(keys.wrapped_arks.as_slice())),
        (
            &expected.wrapped_openpgp,
            Some(keys.wrapped_openpgp.as_slice()),
        ),
        (&expected.wrapped_mek, Some(keys.wrapped_mek.as_slice())),
        (
            &expected.wrapped_thread_hmac,
            Some(keys.wrapped_thread_hmac.as_slice()),
        ),
        (&expected.wrapped_aik, Some(keys.wrapped_aik.as_slice())),
    ]
    .into_iter()
    .all(|(expected, stored)| match expected {
        Given::Absent => true,
        Given::Null => stored.is_none(),
        Given::Value(FixedBytes(digest)) => {
            stored.is_some_and(|bytes| <[u8; 32]>::from(Sha256::digest(bytes)) == *digest)
        }
    })
}

fn key_patch_refusal(
    now: &KeysNow,
    patch: &KeyPatch,
    from_login: bool,
    id: &str,
) -> Option<SetError> {
    if id != Singleton.to_text() {
        return Some(SetError::Only(SetErrorName::NotFound));
    }
    if patch.wrapped_arks.is_some()
        || patch.wrapped_mek.is_some()
        || patch.wrapped_thread_hmac.is_some()
        || patch.wrapped_aik.is_some()
        || (patch.wrapped_openpgp.is_some() && !from_login)
    {
        return Some(SetError::Only(SetErrorName::Forbidden));
    }
    if patch.key_bundle.is_some() && now.keys.key_bundle.is_none() && !now.has_inbox_and_junk {
        return Some(SetError::InvalidProperties {
            properties: vec!["keyBundle".into()],
        });
    }
    None
}

fn key_object(
    keys: Keys,
    properties: &Given<Vec<KeyProperty>>,
    newest: impl FnOnce() -> Result<Option<Vec<u8>>, MethodErrorType>,
) -> Result<KeyObject, MethodErrorType> {
    use KeyProperty::{
        KeyBundle, SignedDeviceList, SubmissionKey, WrappedAik, WrappedArks, WrappedMek,
        WrappedOpenpgp, WrappedThreadHmac,
    };
    let asked = |property| match properties {
        Given::Value(selected) => selected.contains(&property),
        Given::Absent | Given::Null => true,
    };
    Ok(KeyObject {
        id: Singleton,
        submission_key: if asked(SubmissionKey) {
            key_bytes_or_null(newest()?)?
        } else {
            Given::Absent
        },
        key_bundle: if asked(KeyBundle) {
            key_bytes_or_null(keys.key_bundle)?
        } else {
            Given::Absent
        },
        signed_device_list: if asked(SignedDeviceList) {
            Given::Value(key_bytes(keys.signed_device_list)?)
        } else {
            Given::Absent
        },
        wrapped_arks: if asked(WrappedArks) {
            Given::Value(FixedBytes(keys.wrapped_arks))
        } else {
            Given::Absent
        },
        wrapped_openpgp: asked(WrappedOpenpgp)
            .then(|| key_bytes(keys.wrapped_openpgp))
            .transpose()?,
        wrapped_mek: asked(WrappedMek).then_some(FixedBytes(keys.wrapped_mek)),
        wrapped_thread_hmac: asked(WrappedThreadHmac)
            .then_some(FixedBytes(keys.wrapped_thread_hmac)),
        wrapped_aik: asked(WrappedAik).then_some(FixedBytes(keys.wrapped_aik)),
    })
}

fn key_bytes<const MIN: usize, const MAX: usize>(
    stored: Vec<u8>,
) -> Result<BytesBetween<MIN, MAX>, MethodErrorType> {
    BytesBetween::try_from(Bytes(stored)).map_err(|_| MethodErrorType::ServerFail)
}

fn key_bytes_or_null<const MIN: usize, const MAX: usize>(
    stored: Option<Vec<u8>>,
) -> Result<Given<BytesBetween<MIN, MAX>>, MethodErrorType> {
    Ok(stored
        .map(key_bytes)
        .transpose()?
        .map_or(Given::Null, Given::Value))
}

#[cfg(test)]
mod tests {
    mod key_get;

    use super::*;

    /// A limit without a form on the wire cannot be stored by the test vault, so the conversions are asked here.
    #[test]
    fn a_stored_number_without_a_form_is_our_fault() {
        let fault = Some(MethodErrorType::ServerFail);
        assert_eq!(number(-1).err(), fault);
        assert_eq!(number(1 << 53).err(), fault);
        // The largest the wire has, and the limit of the example of SCR-061, which is above 2^32.
        for stored in [5_368_709_120, (1 << 53) - 1] {
            let written = number(stored).map(UnsignedInt::get);
            assert_eq!(written, Ok(stored.cast_unsigned()));
        }
        let usage = Usage {
            used: 0,
            limit: 1 << 53,
        };
        assert_eq!(object(&usage, false, true).err(), fault);
        // Who does not ask for it is served.
        let used_only = object(&usage, true, false).unwrap();
        assert_eq!(used_only.used, number(0).ok());
        assert_eq!(used_only.hard_limit, None);
    }
}
