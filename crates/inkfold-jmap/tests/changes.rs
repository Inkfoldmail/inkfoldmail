#![forbid(unsafe_code)]
//! `/changes` (card T18a3): single pages, and a client that follows the pages of a random history.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroUsize;

use inkfold_jmap::{ChangesError, LogRow, LogView, changes_since};
use proptest::collection::vec;
use proptest::prelude::*;

/// The stored numbers of `op`, written out here and not taken from the product code.
const CREATED: i64 = 1;
const UPDATED: i64 = 2;
const DESTROYED: i64 = 3;

/// A change, an item and an operation.
type Entry = (i64, i64, i64);

fn row((change_id, item_id, op): Entry) -> LogRow {
    LogRow {
        change_id,
        item_id,
        op,
    }
}

/// A page, with the `Debug` that the product's type leaves out.
#[derive(Debug, PartialEq, Eq)]
struct Page {
    created: Vec<i64>,
    updated: Vec<i64>,
    destroyed: Vec<i64>,
    new_state: i64,
    has_more: bool,
}

fn ask(since: i64, max: usize, log: &LogView<'_>) -> Result<Page, ChangesError> {
    let got = changes_since(since, NonZeroUsize::MIN.saturating_add(max - 1), log)?;
    Ok(Page {
        created: got.created,
        updated: got.updated,
        destroyed: got.destroyed,
        new_state: got.new_state,
        has_more: got.has_more,
    })
}

/// One page from exactly these rows, with a log that is kept from state 0 on.
fn page(since: i64, max: usize, last_change: i64, rows: &[Entry]) -> Result<Page, ChangesError> {
    let rows: Vec<LogRow> = rows.iter().copied().map(row).collect();
    let log = LogView {
        last_change,
        min_retained: 0,
        rows: &rows,
    };
    ask(since, max, &log)
}

fn answer(lists: [&[i64]; 3], new_state: i64, has_more: bool) -> Page {
    let [created, updated, destroyed] = lists.map(<[i64]>::to_vec);
    Page {
        created,
        updated,
        destroyed,
        new_state,
        has_more,
    }
}

#[test]
fn a_page_says_what_was_created_updated_and_destroyed() {
    let rows = [(4, 4, CREATED), (5, 2, UPDATED), (6, 1, DESTROYED)];
    assert_eq!(
        page(3, 9, 6, &rows),
        Ok(answer([&[4], &[2], &[1]], 6, false))
    );
}

#[test]
fn a_client_that_is_up_to_date_gets_an_empty_page() {
    assert_eq!(page(0, 1, 0, &[]), Ok(answer([&[], &[], &[]], 0, false)));
    assert_eq!(page(7, 1, 7, &[]), Ok(answer([&[], &[], &[]], 7, false)));
}

#[test]
fn only_the_row_beyond_the_maximum_makes_more() {
    let rows = [(1, 1, CREATED), (2, 2, CREATED), (3, 3, CREATED)];
    assert_eq!(
        page(0, 3, 3, &rows),
        Ok(answer([&[1, 2, 3], &[], &[]], 3, false))
    );
    assert_eq!(
        page(0, 2, 3, &rows),
        Ok(answer([&[1, 2], &[], &[]], 2, true))
    );
    // The view may be longer than one row beyond the maximum.
    assert_eq!(page(0, 1, 3, &rows), Ok(answer([&[1], &[], &[]], 1, true)));
}

#[test]
fn a_state_at_each_border_of_the_log() {
    let from = |since: i64| {
        let rows: Vec<LogRow> = (since.saturating_add(1)..=8)
            .map(|id| row((id, id, CREATED)))
            .collect();
        let log = LogView {
            last_change: 8,
            min_retained: 5,
            rows: &rows,
        };
        ask(since, 9, &log)
    };
    let refused = Err(ChangesError::CannotCalculate);
    assert_eq!(from(4), refused, "too old");
    assert_eq!(from(5), Ok(answer([&[6, 7, 8], &[], &[]], 8, false)));
    assert_eq!(from(6), Ok(answer([&[7, 8], &[], &[]], 8, false)));
    assert_eq!(from(7), Ok(answer([&[8], &[], &[]], 8, false)));
    assert_eq!(from(8), Ok(answer([&[], &[], &[]], 8, false)));
    assert_eq!(from(9), refused, "ahead of the log");
    assert_eq!(from(i64::MAX), refused);
    assert_eq!(from(-1), refused);
}

#[test]
fn a_page_never_ends_inside_a_change() {
    let rows = [
        (1, 1, CREATED),
        (2, 2, CREATED),
        (2, 3, CREATED),
        (2, 4, CREATED),
        (3, 5, CREATED),
    ];
    // Two or three rows would cut change 2.
    for max in [1, 2, 3] {
        assert_eq!(
            page(0, max, 3, &rows),
            Ok(answer([&[1], &[], &[]], 1, true))
        );
    }
    assert_eq!(
        page(0, 4, 3, &rows),
        Ok(answer([&[1, 2, 3, 4], &[], &[]], 2, true))
    );
    // No page of two rows can hold change 2, and one of three can.
    assert_eq!(
        page(1, 2, 3, &rows[1..]),
        Err(ChangesError::CannotCalculate)
    );
    assert_eq!(
        page(1, 3, 3, &rows[1..]),
        Ok(answer([&[2, 3, 4], &[], &[]], 2, true))
    );
}

#[test]
fn an_empty_page_still_moves_the_state_on() {
    let rows = [(1, 1, CREATED), (2, 1, DESTROYED), (3, 3, CREATED)];
    assert_eq!(page(0, 2, 3, &rows), Ok(answer([&[], &[], &[]], 2, true)));
}

#[test]
fn created_on_one_page_and_destroyed_on_the_next() {
    let rows = [(1, 1, CREATED), (2, 1, DESTROYED)];
    assert_eq!(page(0, 1, 2, &rows), Ok(answer([&[1], &[], &[]], 1, true)));
    assert_eq!(
        page(1, 1, 2, &rows[1..]),
        Ok(answer([&[], &[], &[1]], 2, false))
    );
}

/// The list an item belongs in after these operations on it: `c`, `u`, `d`, or `-` for none.
///
/// The first three groups are what a log can hold. An id never comes back (SCR-038, decision 3), so the last
/// group is what only a faulty log holds; the list is then the net effect.
const FOLDED: [(&str, char); 39] = [
    // One operation.
    ("c", 'c'),
    ("u", 'u'),
    ("d", 'd'),
    // Two.
    ("cu", 'c'),
    ("cd", '-'),
    ("uu", 'u'),
    ("ud", 'd'),
    // Three.
    ("cuu", 'c'),
    ("cud", '-'),
    ("uuu", 'u'),
    ("uud", 'd'),
    // Faulty.
    ("cc", 'c'),
    ("uc", 'u'),
    ("dc", 'u'),
    ("du", 'u'),
    ("dd", 'd'),
    ("ccc", 'c'),
    ("ccu", 'c'),
    ("ccd", '-'),
    ("cuc", 'c'),
    ("cdc", 'c'),
    ("cdu", 'c'),
    ("cdd", '-'),
    ("ucc", 'u'),
    ("ucu", 'u'),
    ("ucd", 'd'),
    ("uuc", 'u'),
    ("udc", 'u'),
    ("udu", 'u'),
    ("udd", 'd'),
    ("dcc", 'u'),
    ("dcu", 'u'),
    ("dcd", 'd'),
    ("duc", 'u'),
    ("duu", 'u'),
    ("dud", 'd'),
    ("ddc", 'u'),
    ("ddu", 'u'),
    ("ddd", 'd'),
];

#[test]
fn every_pair_and_triple_of_operations_on_one_item() {
    let list_of = |ops: &str| FOLDED.iter().find(|(known, _)| *known == ops).unwrap().1;
    let lists =
        |list: char| ['c', 'u', 'd'].map(|known| if known == list { &[1_i64][..] } else { &[] });
    let names: BTreeSet<&str> = FOLDED.iter().map(|(ops, _)| *ops).collect();
    assert_eq!(names.len(), 3 + 9 + 27);

    for (ops, _) in FOLDED {
        let rows: Vec<Entry> = (1..)
            .zip(ops.chars())
            .map(|(change, op)| {
                let op = match op {
                    'c' => CREATED,
                    'u' => UPDATED,
                    _ => DESTROYED,
                };
                (change, 1, op)
            })
            .collect();
        let last = i64::try_from(rows.len()).unwrap();
        // On one page, and cut in two at every place.
        for max in 1..=rows.len() {
            let state = i64::try_from(max).unwrap();
            assert_eq!(
                page(0, max, last, &rows),
                Ok(answer(lists(list_of(&ops[..max])), state, state < last)),
                "{ops}, the first {max}"
            );
            if state < last {
                assert_eq!(
                    page(state, 9, last, &rows[max..]),
                    Ok(answer(lists(list_of(&ops[max..])), last, false)),
                    "{ops}, after the first {max}"
                );
            }
        }
    }
}

#[test]
fn rows_that_are_not_the_log_are_an_error() {
    type Case = (&'static str, i64, i64, &'static [Entry]);
    let broken: [Case; 13] = [
        ("out of order", 0, 2, &[(2, 2, CREATED), (1, 1, CREATED)]),
        (
            "items out of order",
            0,
            1,
            &[(1, 2, CREATED), (1, 1, CREATED)],
        ),
        ("a row twice", 0, 1, &[(1, 1, CREATED), (1, 1, CREATED)]),
        ("at since", 1, 2, &[(1, 1, CREATED), (2, 2, CREATED)]),
        ("below since", 2, 3, &[(1, 1, CREATED), (3, 3, CREATED)]),
        (
            "above the last change",
            0,
            1,
            &[(1, 1, CREATED), (2, 2, CREATED)],
        ),
        ("only above the last change", 1, 1, &[(2, 2, CREATED)]),
        ("operation 0", 0, 1, &[(1, 1, 0)]),
        ("operation 4", 0, 1, &[(1, 1, 4)]),
        // Without these four a client would pass over a change and never hear of it.
        ("the first row is missing", 0, 2, &[(2, 2, CREATED)]),
        (
            "a row in the middle",
            0,
            3,
            &[(1, 1, CREATED), (3, 3, CREATED)],
        ),
        (
            "the end is missing",
            0,
            3,
            &[(1, 1, CREATED), (2, 2, CREATED)],
        ),
        ("all rows are missing", 0, 1, &[]),
    ];
    for (what, since, last_change, rows) in broken {
        assert_eq!(
            page(since, 9, last_change, rows),
            Err(ChangesError::BrokenLog),
            "{what}"
        );
    }
}

#[test]
fn a_store_that_reads_no_row_beyond_the_maximum_is_noticed() {
    let rows = [(1, 1, CREATED), (2, 2, CREATED)];
    assert_eq!(page(0, 2, 3, &rows), Err(ChangesError::BrokenLog));
}

#[test]
fn the_row_beyond_the_maximum_is_checked_too() {
    for beyond in [(3, 3, CREATED), (1, 1, CREATED), (2, 2, 4)] {
        assert_eq!(
            page(0, 1, 3, &[(1, 1, CREATED), beyond]),
            Err(ChangesError::BrokenLog)
        );
    }
}

#[test]
fn the_state_never_passes_the_last_change() {
    let rows = [(1, 1, CREATED), (2, 2, CREATED), (3, 3, CREATED)];
    assert_eq!(page(0, 2, 1, &rows), Err(ChangesError::BrokenLog));
}

#[test]
fn the_largest_numbers_do_not_overflow() {
    let (last, before) = (i64::MAX, i64::MAX - 1);
    let largest = usize::MAX;
    assert_eq!(
        page(before, largest, last, &[(last, last, CREATED)]),
        Ok(answer([&[last], &[], &[]], last, false))
    );
    assert_eq!(
        page(last, largest, last, &[]),
        Ok(answer([&[], &[], &[]], last, false))
    );
    assert_eq!(
        page(last, largest, last, &[(i64::MIN, 1, CREATED)]),
        Err(ChangesError::BrokenLog)
    );
}

#[test]
fn inv_7_an_error_carries_no_number_of_the_log() {
    for error in [ChangesError::CannotCalculate, ChangesError::BrokenLog] {
        let text = format!("{error} {error:?}");
        assert!(!text.contains(|c: char| c.is_ascii_digit()), "{text}");
    }
    assert_ne!(
        ChangesError::CannotCalculate.to_string(),
        ChangesError::BrokenLog.to_string()
    );
}

/// The items there are, each with the change that last touched it.
type Items = BTreeMap<i64, i64>;

/// A server that remembers its items as they were after every change. The key of `states` is the state.
struct Server {
    rows: Vec<Entry>,
    states: BTreeMap<i64, Items>,
}

/// One entry for each change: for each of its rows, what to do and to which item.
type History = Vec<Vec<(i64, prop::sample::Index)>>;

fn serve(history: &History) -> Server {
    let mut server = Server {
        rows: Vec::new(),
        states: BTreeMap::from([(0, Items::new())]),
    };
    let mut before = Items::new();
    let mut next_item = 1;
    for (change, entries) in (1..).zip(history) {
        let mut after = before.clone();
        let mut touched = BTreeMap::new();
        for (op, which) in entries {
            // One change has one row for an item at most: the key of the table says so.
            let free: Vec<i64> = before
                .keys()
                .copied()
                .filter(|id| !touched.contains_key(id))
                .collect();
            let (item, op) = if free.is_empty() || *op == CREATED {
                next_item += 1;
                (next_item, CREATED)
            } else {
                (*which.get(&free), *op)
            };
            touched.insert(item, op);
            if op == DESTROYED {
                after.remove(&item);
            } else {
                after.insert(item, change);
            }
        }
        server
            .rows
            .extend(touched.into_iter().map(|(item, op)| (change, item, op)));
        server.states.insert(change, after.clone());
        before = after;
    }
    server
}

impl Server {
    /// The query of SCR-038, decision 3, at the time when `last_change` was the last change.
    fn read(&self, since: i64, max: usize, last_change: i64) -> Vec<Entry> {
        self.rows
            .iter()
            .copied()
            .filter(|(change, _, _)| (since + 1..=last_change).contains(change))
            .take(max + 1)
            .collect()
    }
}

/// Histories whose changes have up to `width` rows, and the width.
fn histories() -> impl Strategy<Value = (usize, History)> {
    let op = prop_oneof![2 => Just(CREATED), 2 => Just(UPDATED), 2 => Just(DESTROYED)];
    (1_usize..=3).prop_flat_map(move |width| {
        let change = vec((op.clone(), any::<prop::sample::Index>()), 1..=width);
        (Just(width), vec(change, 0..40))
    })
}

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::with_cases(1_000) })]

    #[test]
    fn a_client_that_follows_the_pages_ends_with_the_servers_items(
        (width, history) in histories(),
        start in any::<prop::sample::Index>(),
        // For each call, the rows above the least maximum, and the changes that arrive before it.
        calls in vec((0_usize..6, 0_usize..6), 1..8),
    ) {
        let server = serve(&history);
        let end = i64::try_from(history.len()).unwrap();
        let mut state = i64::try_from(start.index(history.len() + 1)).unwrap();
        let mut client: BTreeSet<i64> = server.states[&state].keys().copied().collect();
        let mut last_change = state;
        let mut calls = calls.into_iter().cycle();

        // Every call moves on by one change at least, so this is more than enough.
        for _ in 0..=history.len() {
            let (above, arrived) = calls.next().unwrap();
            let max = width + above;
            // One change at least arrives, so the history ends.
            last_change = end.min(last_change + 1 + i64::try_from(arrived).unwrap());

            let rows = server.read(state, max, last_change);
            let got = page(state, max, last_change, &rows).unwrap();

            // The page is the difference between the server's items at the two states.
            let (old, new) = (&server.states[&state], &server.states[&got.new_state]);
            let only_in = |one: &Items, other: &Items| -> Vec<i64> {
                one.keys().copied().filter(|id| !other.contains_key(id)).collect()
            };
            let touched: Vec<i64> = new
                .iter()
                .filter(|(id, version)| old.get(id).is_some_and(|before| before != *version))
                .map(|(id, _)| *id)
                .collect();
            prop_assert_eq!(&got.created, &only_in(new, old));
            prop_assert_eq!(&got.updated, &touched);
            prop_assert_eq!(&got.destroyed, &only_in(old, new));

            prop_assert!(got.created.len() + got.updated.len() + got.destroyed.len() <= max);
            prop_assert_eq!(got.has_more, got.new_state < last_change);
            prop_assert!(got.new_state >= state);
            prop_assert!(!got.has_more || got.new_state > state, "the pages would never end");

            for id in &got.created {
                prop_assert!(client.insert(*id));
            }
            for id in &got.destroyed {
                prop_assert!(client.remove(id));
            }
            state = got.new_state;
            if state == end {
                break;
            }
        }
        prop_assert_eq!(state, end);
        prop_assert!(client.iter().eq(server.states[&end].keys()));
    }

    #[test]
    fn any_numbers_give_a_page_or_an_error(
        since in -3_i64..6,
        max in 1_usize..5,
        last_change in -3_i64..6,
        min_retained in -3_i64..6,
        rows in vec((-3_i64..6, -3_i64..6, -1_i64..5), 0..6),
    ) {
        let rows: Vec<LogRow> = rows.into_iter().map(row).collect();
        let log = LogView { last_change, min_retained, rows: &rows };
        if let Ok(got) = ask(since, max, &log) {
            prop_assert!((since..=last_change).contains(&got.new_state));
            prop_assert_eq!(got.has_more, got.new_state < last_change);
        }
    }
}
