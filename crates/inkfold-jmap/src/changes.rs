use std::collections::BTreeMap;
use std::fmt;
use std::num::NonZeroUsize;

// The stored numbers of `op` (SCR-038, decision 1). What lies between the two is "updated".
const CREATED: i64 = 1;
const DESTROYED: i64 = 3;

/// One row of `changelog` for one type. `op` is the stored number: 1 created, 2 updated, 3 destroyed.
#[derive(Clone, Copy)]
pub struct LogRow {
    pub change_id: i64,
    pub item_id: i64,
    pub op: i64,
}

/// What the store read for one type, all of it in one read transaction.
#[derive(Clone, Copy)]
pub struct LogView<'a> {
    pub last_change: i64,
    /// The lowest state that can still be answered.
    pub min_retained: i64,
    /// The rows above the client's state, by `change_id` and then `item_id`. Read **one more than the
    /// maximum**: that row tells whether the last change of the page is whole.
    pub rows: &'a [LogRow],
}

/// One page. Each item is in one list at most, and an item created and destroyed inside the page is in none.
/// So all three lists can be empty while `has_more` is true.
// No `Debug`: the ids of an account must not reach a log (INV-7).
pub struct Changes {
    pub created: Vec<i64>,
    pub updated: Vec<i64>,
    pub destroyed: Vec<i64>,
    /// The state of a client that has applied this page, and the `since` of its next call.
    pub new_state: i64,
    pub has_more: bool,
}

/// Why there is no page. It carries nothing of the log (INV-7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChangesError {
    /// The state is too old or ahead of the log, or one change has more rows than the maximum. On the wire
    /// `cannotCalculateChanges`: the client drops its cache.
    CannotCalculate,
    /// The rows are not the log that `last_change` promises. A fault of the server, and the client's cache is
    /// still good.
    BrokenLog,
}

impl fmt::Display for ChangesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::CannotCalculate => "the changes from this state cannot be calculated",
            Self::BrokenLog => "the change log is broken",
        })
    }
}

impl std::error::Error for ChangesError {}

/// Calculates one page of `/changes` from the state `since`, over at most `max` rows of the log.
///
/// `max` counts rows and not items, so a page can name fewer items than `max`, and never more.
///
/// # Errors
///
/// See [`ChangesError`].
pub fn changes_since(
    since: i64,
    max: NonZeroUsize,
    log: &LogView<'_>,
) -> Result<Changes, ChangesError> {
    if since < log.min_retained || since > log.last_change {
        return Err(ChangesError::CannotCalculate);
    }

    // Change ids have no gaps (SCR-038, decision 3). A missing one is a change the client would never hear of.
    // No row can follow this pair with the same change id, so a row at `since` is refused.
    let mut last = (since, i64::MAX);
    for row in log.rows {
        let follows = if row.change_id == last.0 {
            row.item_id > last.1
        } else {
            last.0.checked_add(1) == Some(row.change_id)
        };
        if !follows || row.change_id > log.last_change || !(CREATED..=DESTROYED).contains(&row.op) {
            return Err(ChangesError::BrokenLog);
        }
        last = (row.change_id, row.item_id);
    }

    // A page never ends inside a change: a row beyond it may belong to the last change that has begun.
    let new_state = match log.rows.get(max.get()) {
        Some(beyond) if beyond.change_id - 1 == since => return Err(ChangesError::CannotCalculate),
        Some(beyond) => beyond.change_id - 1,
        None if last.0 == log.last_change => log.last_change,
        None => return Err(ChangesError::BrokenLog),
    };

    // The first and the last operation on each item.
    let mut items = BTreeMap::new();
    for row in log.rows.iter().take_while(|row| row.change_id <= new_state) {
        items.entry(row.item_id).or_insert((row.op, row.op)).1 = row.op;
    }

    let mut changes = Changes {
        created: Vec::new(),
        updated: Vec::new(),
        destroyed: Vec::new(),
        new_state,
        has_more: new_state < log.last_change,
    };
    for (item, (first, last)) in items {
        match (first == CREATED, last == DESTROYED) {
            (true, true) => {}
            (true, false) => changes.created.push(item),
            (false, true) => changes.destroyed.push(item),
            (false, false) => changes.updated.push(item),
        }
    }
    Ok(changes)
}
