//! `Quota/get` and `Key/get` (cards T47a and T47b1, SCR-061 sections 8 and 9).
//!
//! The handler gets the handle of the caller's own account and opens nothing (INV-11). Nothing is logged (INV-7).

use std::collections::BTreeSet;

use inkfold_store::{Keys, Usage};
use inkfold_wire::{
    Answer, Arguments, Bytes, BytesBetween, FixedBytes, Given, KeyGet, KeyGetAnswer, KeyObject,
    KeyProperty, MethodErrorType, QuotaGet, QuotaGetAnswer, QuotaObject, QuotaProperty, Singleton,
    UnsignedInt,
};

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
