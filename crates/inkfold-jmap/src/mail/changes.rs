//! `Mailbox/changes` and `EncryptedEmail/changes` (SCR-061, section 1.4).

use std::num::NonZeroUsize;

use inkfold_store::ItemType;
use inkfold_wire::{
    Answer, Arguments, Changes, ChangesArgs, EmailId, Error, Given, MailboxId, MethodErrorType,
    State,
};

use super::{invalid, on_wire, unwritable};
use crate::{ChangesError, LogRow, LogView, Ready, changes_since, store_failed};

/// The most rows of the log, and so the most ids, of one answer.
pub(super) const MOST: NonZeroUsize = NonZeroUsize::MIN.saturating_add(4_095);

pub(crate) fn mailbox(args: Arguments) -> Result<Ready, MethodErrorType> {
    changes::<MailboxId>(args, ItemType::Mailbox, Answer::of)
}

pub(crate) fn email(args: Arguments) -> Result<Ready, MethodErrorType> {
    changes::<EmailId>(args, ItemType::EncryptedEmail, Answer::of)
}

/// `write` is [`Answer::of`] for the ids of this type.
fn changes<Id: TryFrom<i64> + 'static>(
    args: Arguments,
    of: ItemType,
    write: fn(&Changes<Id>) -> Result<Answer, Error>,
) -> Result<Ready, MethodErrorType> {
    let ChangesArgs {
        account_id,
        since_state,
        max_changes,
    } = args.into_type().map_err(invalid)?;
    let max = match max_changes {
        // What does not fit into a `usize` is above the most that is given.
        Given::Value(asked) => usize::try_from(asked.get())
            .ok()
            .and_then(NonZeroUsize::new)
            .map_or(MOST, |asked| asked.min(MOST)),
        Given::Absent | Given::Null => MOST,
    };
    Ok(Box::new(move |handle| {
        let since = since_state.get();
        // The store reads one row more than `max`, and all of them go on.
        let log = handle.changes(of, since, max).map_err(store_failed)?;
        let rows: Vec<LogRow> = log
            .rows
            .iter()
            .map(|row| LogRow {
                change_id: row.change_id,
                item_id: row.item_id,
                op: row.op,
            })
            .collect();
        let view = LogView {
            last_change: log.last_change,
            min_retained: log.min_retained,
            rows: &rows,
        };
        let page = changes_since(since, max, &view).map_err(failed)?;
        let ids = |stored: Vec<i64>| {
            stored
                .into_iter()
                .map(on_wire)
                .collect::<Result<Vec<Id>, _>>()
        };
        write(&Changes {
            account_id,
            old_state: since_state,
            new_state: on_wire::<State, _>(page.new_state)?,
            has_more_changes: page.has_more,
            created: ids(page.created)?,
            updated: ids(page.updated)?,
            destroyed: ids(page.destroyed)?,
        })
        .map_err(unwritable)
    }))
}

fn failed(error: ChangesError) -> MethodErrorType {
    match error {
        ChangesError::CannotCalculate => MethodErrorType::CannotCalculateChanges,
        // The client keeps its cache: it is still good.
        ChangesError::BrokenLog => MethodErrorType::ServerFail,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_broken_log_is_our_fault() {
        assert_eq!(
            failed(ChangesError::CannotCalculate),
            MethodErrorType::CannotCalculateChanges
        );
        assert_eq!(failed(ChangesError::BrokenLog), MethodErrorType::ServerFail);
    }
}
