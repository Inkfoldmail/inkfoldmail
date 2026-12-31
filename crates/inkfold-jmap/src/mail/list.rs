//! `EncryptedEmail/query` (SCR-061, section 3.3) and `Thread/get` (section 4).

use std::collections::BTreeSet;
use std::num::NonZeroUsize;

use inkfold_store::{Filter, Thread};
use inkfold_wire::{
    Answer, Arguments, EmailFilter, EmailId, EmailQuery, EmailQueryAnswer, False, FixedBytes,
    Given, Keyword, MethodErrorType, ThreadGet, ThreadGetAnswer, ThreadId, ThreadObject,
    ThreadProperty, UnsignedInt,
};

use super::{in_order, invalid, on_wire, unwritable, wanted};
use crate::{Ready, store_failed};

/// The most ids of one page.
const PAGE: usize = 256;
/// The most messages of one thread.
pub(super) const THREAD: NonZeroUsize = NonZeroUsize::MIN.saturating_add(1_023);

pub(crate) fn query(args: Arguments) -> Result<Ready, MethodErrorType> {
    let EmailQuery {
        account_id,
        filter,
        sort,
        position,
        limit,
        calculate_total,
    } = args.into_type().map_err(invalid)?;
    let filter = match filter {
        Given::Value(filter) => Some(filter),
        Given::Absent | Given::Null => None,
    };
    let ascending = matches!(sort, Given::Value([sort]) if sort.is_ascending);
    // `Some` is the limit that was asked for and is served. Else the page has 256, and the answer says so.
    let asked = match limit {
        Given::Value(limit) => usize::try_from(limit.get()).ok().filter(|&n| n <= PAGE),
        Given::Absent | Given::Null => None,
    };
    let position = match position {
        Some(position) => position,
        None => on_wire(0_u64)?,
    };
    let total = calculate_total == Some(true);
    Ok(Box::new(move |handle| {
        let listed = handle
            .query(
                &of_store(filter.as_ref())?,
                ascending,
                position.get(),
                asked.unwrap_or(PAGE),
                total,
            )
            .map_err(store_failed)?;
        let ids = listed.ids.into_iter().map(on_wire);
        let total = listed.total.map(on_wire::<u64, _>);
        let limit = asked.is_none().then_some(PAGE);
        Answer::of(&EmailQueryAnswer {
            account_id,
            query_state: on_wire(listed.state)?,
            can_calculate_changes: False::No,
            position,
            ids: ids.collect::<Result<_, _>>()?,
            total: total
                .transpose()?
                .map(on_wire::<UnsignedInt, _>)
                .transpose()?,
            limit: limit
                .map(|limit| on_wire::<u64, _>(limit).and_then(on_wire::<UnsignedInt, _>))
                .transpose()?,
        })
        .map_err(unwritable)
    }))
}

fn of_store(filter: Option<&EmailFilter>) -> Result<Filter<'static>, MethodErrorType> {
    let Some(filter) = filter else {
        return Ok(Filter::default());
    };
    let hour = |hour: Option<UnsignedInt>| hour.map(|h| on_wire(h.get())).transpose();
    Ok(Filter {
        mailbox: filter.in_mailbox.map(inkfold_wire::MailboxId::get),
        has_keyword: filter.has_keyword.map(Keyword::as_str),
        not_keyword: filter.not_keyword.map(Keyword::as_str),
        from_hour: hour(filter.after_hour)?,
        before_hour: hour(filter.before_hour)?,
    })
}

pub(crate) fn threads(args: Arguments) -> Result<Ready, MethodErrorType> {
    let ThreadGet {
        account_id,
        ids,
        properties,
    } = args.into_type().map_err(invalid)?;
    let email_ids = wanted(properties)(ThreadProperty::EmailIds);
    let hints: BTreeSet<[u8; 32]> = in_order(ids).into_iter().map(|id| id.0).collect();
    Ok(Box::new(move |handle| {
        let found = handle.threads(&hints, THREAD).map_err(store_failed)?;
        let mut not_found = hints;
        for thread in &found {
            not_found.remove(&thread.hint);
        }
        Answer::of(&ThreadGetAnswer {
            account_id,
            list: found
                .into_iter()
                .map(|thread| object(thread, email_ids))
                .collect::<Result<_, _>>()?,
            not_found: not_found
                .into_iter()
                .map(FixedBytes)
                .collect::<Vec<ThreadId>>(),
        })
        .map_err(unwritable)
    }))
}

fn object(thread: Thread, email_ids: bool) -> Result<ThreadObject, MethodErrorType> {
    let ids = || thread.emails.into_iter().map(on_wire).collect();
    Ok(ThreadObject {
        id: FixedBytes(thread.hint),
        email_ids: email_ids
            .then(ids)
            .map(|ids: Result<Vec<EmailId>, _>| ids)
            .transpose()?,
    })
}

#[cfg(test)]
mod tests {
    use inkfold_wire::{AccountId, Answer};

    use super::*;

    /// 256 threads of 1,024 messages with the longest ids that there are: the longest answer of `Thread/get`. It
    /// stays below the 8,388,608 bytes after which the door runs no later call.
    #[test]
    fn the_largest_thread_answer_is_short_enough() {
        let thread = || Thread {
            hint: [0xff; 32],
            emails: vec![i64::MAX; 1_024],
        };
        let list = (0..256).map(|_| object(thread(), true).unwrap()).collect();
        let answer = Answer::of(&ThreadGetAnswer {
            account_id: AccountId([0xff; 16]),
            list,
            not_found: Vec::new(),
        });
        let written = answer.unwrap().written();
        assert!(written > 4_000_000 && written <= 8_388_608, "{written}");
    }
}
