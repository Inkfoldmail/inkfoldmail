//! `Quota/get` (card T47a; SCR-061, section 8). `Key` follows in this module (card T47b).
//!
//! The handler gets the handle of the caller's own account and opens nothing (INV-11). Nothing is logged (INV-7).

use std::collections::BTreeSet;

use inkfold_wire::{
    Answer, Arguments, Given, MethodErrorType, QuotaGet, QuotaGetAnswer, QuotaObject,
    QuotaProperty, Singleton, UnsignedInt,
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
        let mut list = Vec::new();
        if ids.is_none() || asked.len() < asked_before {
            list.push(QuotaObject {
                id: Singleton,
                used: with_used.then(|| number(usage.used)).transpose()?,
                hard_limit: with_limit.then(|| number(usage.limit)).transpose()?,
            });
        }
        Answer::of(&QuotaGetAnswer {
            account_id,
            list,
            not_found: asked.into_iter().collect(),
        })
        .map_err(|_| MethodErrorType::ServerFail)
    }))
}

/// A stored number on the wire. One that has no form there is a fault of ours.
fn number(stored: i64) -> Result<UnsignedInt, MethodErrorType> {
    u64::try_from(stored)
        .ok()
        .and_then(|stored| UnsignedInt::try_from(stored).ok())
        .ok_or(MethodErrorType::ServerFail)
}
