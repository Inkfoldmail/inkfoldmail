//! Reading, listing and changing mail (SCR-061, sections 3 and 4), on real files and on both sources.

use std::collections::{BTreeMap, BTreeSet};

use super::mailbox::{at_step, named};
use super::sweep::everything;
use super::*;
use crate::PushHandle;
use EmailRefused::{BadMailboxes, NotFound, WillDestroy};

const HINT: [u8; 32] = [0x11; 32];
const OTHER: [u8; 32] = [0x22; 32];
/// The answer of one call with several messages (SCR-061, 3.2).
const ANSWER: u64 = 8_388_608;
const ALL: Filter<'_> = Filter {
    mailbox: None,
    has_keyword: None,
    not_keyword: None,
    from_hour: None,
    before_hour: None,
};

/// Messages `first` to `last` in the inbox, as SQL puts them there: without a body, a charge or a log entry.
/// `hour` and `field` are SQL, with `i` for the id.
fn put(data: &Data, first: i64, last: i64, hour: &str, field: &str) {
    data.sql(&format!(
        "BEGIN;
         INSERT INTO email(id, blob_id, pkesk, envelope, routing, received_hour, size_bucket, size_bytes, edge_sig,
             seal_epoch, created_change)
         WITH RECURSIVE n(i) AS (SELECT {first} UNION ALL SELECT i+1 FROM n WHERE i<{last})
         SELECT i, CAST(printf('%016d',i) AS BLOB), {field}, {field}, zeroblob(39), {hour}, 0, 0, zeroblob(64), 1, i FROM n;
         INSERT INTO email_mailbox SELECT id, 1 FROM email WHERE id>={first};
         UPDATE state SET last_change={last} WHERE type=2;
         COMMIT;"
    ));
}

fn deliver(store: &AccountStore, count: u8) {
    for id in 1..=count {
        assert_eq!(
            send(store, id, b"body"),
            Inserted::Committed(PushHandles::default())
        );
    }
}

fn ids(ids: impl IntoIterator<Item = i64>) -> BTreeSet<i64> {
    ids.into_iter().collect()
}

fn emails(store: &AccountStore, ids: &BTreeSet<i64>) -> Emails {
    let found = store.emails(ALICE, ids, true, true, ANSWER);
    found.ok().unwrap()
}

/// What became of a call for both fields of these messages: how many it gave.
fn count(store: &AccountStore, asked: &[i64], most: u64) -> Result<usize, StoreError> {
    let found = store.emails(ALICE, &ids(asked.iter().copied()), true, true, most);
    found.map(|found| found.list.len())
}

/// The newest first, all of them.
fn list(store: &AccountStore, filter: &Filter<'_>) -> Vec<i64> {
    let listed = store.query(ALICE, filter, false, 0, usize::MAX, false);
    listed.ok().unwrap().ids
}

fn threads(store: &AccountStore, hints: &[[u8; 32]]) -> Vec<([u8; 32], Vec<i64>)> {
    let hints = hints.iter().copied().collect();
    let found = store.threads(ALICE, &hints, most(1_024)).ok().unwrap();
    let pairs = found.into_iter().map(|thread| (thread.hint, thread.emails));
    pairs.collect()
}

fn patch(
    keywords: &[(&'static str, bool)],
    mailboxes: &[(i64, bool)],
    thread_hint: Edit<[u8; 32]>,
) -> EmailPatch<'static> {
    EmailPatch {
        keywords: keywords.iter().copied().collect(),
        mailboxes: mailboxes.iter().copied().collect(),
        thread_hint,
    }
}

fn marked(keyword: &'static str, set: bool) -> EmailPatch<'static> {
    patch(&[(keyword, set)], &[], Edit::Keep)
}

fn moved(mailboxes: &[(i64, bool)]) -> EmailPatch<'static> {
    patch(&[], mailboxes, Edit::Keep)
}

fn hinted(thread_hint: Edit<[u8; 32]>) -> EmailPatch<'static> {
    patch(&[], &[], thread_hint)
}

/// The states, and what became of each entry.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Done {
    states: [i64; 2],
    updated: Vec<Result<(), EmailRefused>>,
    destroyed: Vec<Result<(), EmailRefused>>,
}

fn copy(done: &SetDone<EmailRefused>) -> Done {
    assert_eq!(done.created, []);
    Done {
        states: [done.old_state, done.new_state],
        updated: done.updated.clone(),
        destroyed: done.destroyed.clone(),
    }
}

fn try_set(store: &AccountStore, set: &EmailSet<'_>) -> Result<Done, StoreError> {
    let done = store.set_emails(ALICE, set, |done| Some(copy(done)));
    done.map(Option::unwrap)
}

fn set(store: &AccountStore, update: &[(i64, EmailPatch<'_>)], destroy: &[i64]) -> Done {
    let set = EmailSet {
        if_in_state: None,
        update,
        destroy,
    };
    try_set(store, &set).unwrap()
}

fn update(store: &AccountStore, id: i64, patch: EmailPatch<'_>) -> Result<(), EmailRefused> {
    set(store, &[(id, patch)], &[]).updated[0]
}

/// The links, keywords and hints of all messages, then the log of type 2 above the deliveries, then both states.
fn marks(data: &Data) -> String {
    let sql = "SELECT concat_ws(' / ',
        (SELECT group_concat(concat_ws(':', email_id, mailbox_id), ' ' ORDER BY email_id, mailbox_id) FROM email_mailbox),
        (SELECT coalesce(group_concat(concat_ws(':', email_id, keyword), ' ' ORDER BY email_id, keyword),'') FROM email_keyword),
        (SELECT coalesce(group_concat(concat_ws(':', id, substr(hex(thread_hint),1,2)), ' ' ORDER BY id),'') FROM email
            WHERE thread_hint IS NOT NULL),
        (SELECT coalesce(group_concat(concat_ws(':', change_id, item_id, op), ' ' ORDER BY change_id),'') FROM changelog
            WHERE type=2 AND op<>1),
        (SELECT group_concat(last_change, ' ' ORDER BY type) FROM state))";
    text(&data.connection(), sql)
}

/// What holds in every account, whatever was done to it. Returns the number of messages.
fn check(data: &Data) -> usize {
    let conn = data.connection();
    assert_eq!(state(&conn).2, "ok");
    for (sql, expected) in [
        ("SELECT count(*) FROM pragma_foreign_key_check", "0"),
        (
            "SELECT count(*) FROM email WHERE id NOT IN (SELECT email_id FROM email_mailbox)",
            "0",
        ),
        // Every entry has a change of its own, without a gap up to the state.
        (
            "SELECT count(*) FROM state s WHERE last_change IS NOT (SELECT count(DISTINCT change_id) FROM changelog c
                 WHERE c.type=s.type) OR last_change IS NOT (SELECT count(*) FROM changelog c WHERE c.type=s.type)
                 OR last_change IS NOT (SELECT coalesce(max(change_id),0) FROM changelog c WHERE c.type=s.type)",
            "0",
        ),
    ] {
        assert_eq!(text(&conn, sql), expected, "{sql}");
    }
    let used = text(&conn, "SELECT used_bytes FROM quota");
    assert_eq!(used, text(&conn, CHARGED));
    let messages = text(&conn, "SELECT count(*) FROM email").parse().unwrap();
    assert_eq!(data.files(), (data.files().0, 0));
    assert_eq!(data.files().0.len(), messages);
    messages
}

#[test]
fn emails_are_read_as_they_were_stored() {
    on_both(|data, source| {
        let store = data.on(source);
        deliver(&store, 3);
        // The columns say something else than the record that came.
        data.sql(
            "UPDATE email SET received_hour=5, size_bucket=6, seal_epoch=4294967295 WHERE id=2",
        );
        let patch = patch(
            &[("$seen", true), ("$flagged", true)],
            &[(2, true)],
            Edit::Set(HINT),
        );
        assert_eq!(update(&store, 2, patch), Ok(()));
        let found = emails(&store, &ids([-1, 0, 2, 3, 77, i64::MAX]));
        assert_eq!(found.state, 4);
        let [second, third] = &found.list[..] else {
            panic!("not two messages")
        };
        assert_eq!((second.id, third.id), (2, 3));
        assert_eq!(second.routing, ROUTING);
        assert_eq!((second.received_hour, second.size_bucket), (5, 6));
        assert_eq!(second.seal_epoch, u32::MAX);
        assert_eq!(second.thread_hint, Some(HINT));
        assert_eq!(second.mailboxes, [1, 2]);
        assert_eq!(second.keywords, ["$flagged", "$seen"]);
        assert_eq!(third.routing, ROUTING);
        assert_eq!((third.received_hour, third.size_bucket), (494_112, 3));
        assert_eq!((third.seal_epoch, third.thread_hint), (7, None));
        assert_eq!((&third.mailboxes[..], third.keywords.len()), (&[1][..], 0));
        for email in &found.list {
            assert_eq!(email.edge_sig, [0xe5; 64]);
            assert_eq!(email.pkesk.as_deref(), Some(PKESK));
            assert_eq!(email.envelope.as_deref(), Some(ENVELOPE));
            let sql = format!(
                "SELECT lower(hex(blob_id)) FROM email WHERE id={}",
                email.id
            );
            let name = text(&data.connection(), &sql);
            assert_eq!(crate::names::blob_id(name.as_ref()), Some(email.blob_id));
        }
        for (pkesk, envelope) in [(false, false), (true, false), (false, true)] {
            let found = store.emails(ALICE, &ids([3]), pkesk, envelope, 0);
            let email = &found.ok().unwrap().list[0];
            assert_eq!(email.pkesk.as_deref(), pkesk.then_some(PKESK));
            assert_eq!(email.envelope.as_deref(), envelope.then_some(ENVELOPE));
        }
        let none = emails(&store, &ids([]));
        assert_eq!((none.state, none.list.len()), (4, 0));
    });
}

/// Together the two fields of each message have 1,048,576 bytes, the limit of SCR-054.
#[test]
fn six_of_the_largest_messages_are_too_large() {
    on_both(|data, source| {
        let store = data.on(source);
        put(data, 1, 6, "1", "zeroblob(524288)");
        let too_large = Err(StoreError::TooLarge);
        assert_eq!(count(&store, &[1, 2, 3, 4, 5, 6], ANSWER), too_large);
        assert_eq!(count(&store, &[1, 2, 3, 4, 5], ANSWER), Ok(5));
        // Those that are not there do not count.
        assert_eq!(count(&store, &[1, 2, 3, 4, 5, 77], ANSWER), Ok(5));
        assert_eq!(count(&store, &[1], 0), Ok(1));
        let six = store.emails(ALICE, &ids(1..=6), false, false, 0);
        assert_eq!(six.ok().unwrap().list.len(), 6);
    });
}

#[test]
fn the_length_of_an_answer_is_counted_as_it_is_written() {
    on_both(|data, source| {
        let store = data.on(source);
        put(data, 1, 3, "1", "zeroblob(i)");
        data.sql("UPDATE email SET envelope=zeroblob(id+3)");
        // 1 to 6 bytes are 2, 3, 4, 6, 7 and 8 characters.
        for (pkesk, envelope, length) in [(true, false, 9), (false, true, 21), (true, true, 30)] {
            let read = |most| {
                let found = store.emails(ALICE, &ids(1..=3), pkesk, envelope, most);
                found.map(|found| found.list.len())
            };
            assert_eq!(read(length), Ok(3));
            assert_eq!(read(length - 1), Err(StoreError::TooLarge));
        }
        // Each is above it. Alone it passes, and so it does when the other one is not there.
        let too_large = Err(StoreError::TooLarge);
        assert_eq!(count(&store, &[2, 3], 1), too_large);
        assert_eq!([2, 3].map(|id| count(&store, &[id], 1)), [Ok(1), Ok(1)]);
        assert_eq!(count(&store, &[3, 77], 1), too_large);
        // The answer comes before any row is read: this one cannot be.
        data.sql("UPDATE email SET received_hour='x' WHERE id=2");
        assert_eq!(count(&store, &[2, 3], 1), too_large);
        assert!(matches!(
            count(&store, &[2, 3], 99),
            Err(StoreError::Database(_))
        ));
    });
}

/// Does `act` before the second question of a call.
fn at_second_ask(store: &mut AccountStore, act: impl Fn() + Send + Sync + 'static) {
    let asked = AtomicUsize::new(0);
    hook(store, move |step, _| {
        if step == Step::Ask && asked.fetch_add(1, Ordering::Relaxed) == 1 {
            act();
        }
        Ok(())
    });
}

/// A writer between the two reads would show a message that the state does not know.
#[test]
fn mail_and_its_state_are_read_together() {
    on_both(|data, source| {
        type Read = fn(&AccountStore) -> (i64, usize);
        let reads: [Read; 2] = [
            |store| {
                let found = emails(store, &ids(1..=9));
                (found.state, found.list.len())
            },
            |store| {
                let found = store.query(ALICE, &ALL, false, 0, 9, true).ok().unwrap();
                assert_eq!(found.total, i64::try_from(found.ids.len()).ok());
                (found.state, found.ids.len())
            },
        ];
        let mut store = data.on(source);
        deliver(&store, 1);
        for (read, id) in reads.into_iter().zip([2, 3]) {
            let other = data.on(source);
            // Settled now: it could not empty the log beside the reader below.
            drop(other.writer(ALICE).unwrap());
            meanwhile(&mut store, Step::Ask, move || {
                assert_eq!(
                    send(&other, id, b"body"),
                    Inserted::Committed(PushHandles::default())
                );
            });
            for there in [id - 1, id] {
                assert_eq!(read(&store), (there.into(), there.into()));
            }
        }
        // A message that goes from one thread to the other is in one of them.
        assert_eq!(update(&store, 1, hinted(Edit::Set(HINT))), Ok(()));
        let other = data.on(source);
        drop(other.writer(ALICE).unwrap());
        at_second_ask(&mut store, move || {
            assert_eq!(update(&other, 1, hinted(Edit::Set(OTHER))), Ok(()));
        });
        assert_eq!(threads(&store, &[HINT, OTHER]), [(HINT, vec![1])]);
        assert_eq!(threads(&store, &[HINT, OTHER]), [(OTHER, vec![1])]);
    });
}

#[test]
fn a_list_is_in_the_order_of_hours_and_then_of_ids() {
    on_both(|data, source| {
        let store = data.on(source);
        // Hours 2, 1, 0, 2, 1, 0.
        put(data, 1, 6, "(6-i)%3", "x'01'");
        let page = |ascending, position, limit| {
            let found = store.query(ALICE, &ALL, ascending, position, limit, true);
            let found = found.ok().unwrap();
            assert_eq!((found.state, found.total), (6, Some(6)));
            found.ids
        };
        assert_eq!(page(false, 0, 9), [4, 1, 5, 2, 6, 3]);
        assert_eq!(page(true, 0, 9), [3, 6, 2, 5, 1, 4]);
        assert_eq!(page(false, 1, 2), [1, 5]);
        assert_eq!(page(true, 5, 2), [4]);
        for position in [6, 7, u64::MAX] {
            assert_eq!(page(false, position, 9), []);
        }
        assert_eq!(page(false, 0, 0), []);
        assert_eq!(page(false, 0, usize::MAX).len(), 6);
        let found = store.query(ALICE, &ALL, false, 0, 1, false).ok().unwrap();
        assert_eq!((found.ids, found.total), (vec![4], None));
    });
}

#[test]
fn a_page_has_as_many_as_were_asked_for() {
    on_both(|data, source| {
        let store = data.on(source);
        put(data, 1, 300, "7", "x'01'");
        for limit in [0, 256, 257] {
            let found = store.query(ALICE, &ALL, false, 0, limit, true);
            let found = found.ok().unwrap();
            assert_eq!((found.ids.len(), found.total), (limit, Some(300)));
        }
    });
}

#[test]
fn each_filter_alone_and_all_together() {
    on_both(|data, source| {
        let store = data.on(source);
        put(data, 1, 5, "i", "x'01'");
        let marks = [
            (1, marked("$seen", true)),
            (
                2,
                patch(
                    &[("$seen", true), ("$flagged", true)],
                    &[(2, true)],
                    Edit::Keep,
                ),
            ),
            (3, patch(&[("$seen", true)], &[(2, true)], Edit::Keep)),
            (4, moved(&[(2, true), (1, false)])),
        ];
        assert_eq!(set(&store, &marks, &[]).updated, [Ok(()); 4]);
        let in_junk = Filter {
            mailbox: Some(2),
            ..ALL
        };
        let seen = Filter {
            has_keyword: Some("$seen"),
            ..ALL
        };
        let not_flagged = Filter {
            not_keyword: Some("$flagged"),
            ..ALL
        };
        let from = |hour| Filter {
            from_hour: Some(hour),
            ..ALL
        };
        let before = |hour| Filter {
            before_hour: Some(hour),
            ..ALL
        };
        let together = Filter {
            mailbox: Some(2),
            has_keyword: Some("$seen"),
            not_keyword: Some("$flagged"),
            from_hour: Some(2),
            before_hour: Some(4),
        };
        let nowhere = Filter {
            mailbox: Some(77),
            ..ALL
        };
        let unknown = Filter {
            has_keyword: Some("' OR 1 --"),
            ..ALL
        };
        for (filter, expected) in [
            // A message in two mailboxes is there once.
            (ALL, &[5, 4, 3, 2, 1][..]),
            (in_junk, &[4, 3, 2]),
            (seen, &[3, 2, 1]),
            (not_flagged, &[5, 4, 3, 1]),
            (from(4), &[5, 4]),
            (from(i64::MAX), &[]),
            (before(3), &[2, 1]),
            (before(i64::MIN), &[]),
            (together, &[3]),
            (nowhere, &[]),
            (unknown, &[]),
        ] {
            assert_eq!(list(&store, &filter), expected);
            let total = store.query(ALICE, &filter, true, 0, 0, true).ok().unwrap();
            assert_eq!(total.total, i64::try_from(expected.len()).ok());
        }
    });
}

/// `None`, or one of these.
fn some<T: Clone + std::fmt::Debug + 'static>(values: Vec<T>) -> impl Strategy<Value = Option<T>> {
    prop::option::of(prop::sample::select(values))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn a_list_and_its_number_are_those_of_a_model(
        // The hour, the mailboxes as bits, and whether it has each keyword.
        mail in prop::collection::vec((0..4_i64, 1..4_i64, any::<bool>(), any::<bool>()), 0..24),
        mailbox in some(vec![1, 2, 77]),
        has_keyword in some(vec!["$seen", "$flagged", "$draft"]),
        not_keyword in some(vec!["$seen", "$flagged", "$draft"]),
        from_hour in some(vec![0, 1, 3, 4]),
        before_hour in some(vec![0, 1, 3, 4]),
        ascending: bool,
        position in 0..8_usize,
        limit in 0..12_usize,
    ) {
        let filter = Filter { mailbox, has_keyword, not_keyword, from_hour, before_hour };
        let mail: Vec<_> = (1_i64..).zip(mail).collect();
        let sql: String = mail
            .iter()
            .flat_map(|(id, (hour, mailboxes, seen, flagged))| {
                let hour = format!("UPDATE email SET received_hour={hour} WHERE id={id};");
                let out = format!("DELETE FROM email_mailbox WHERE email_id={id};");
                let junk = format!("INSERT INTO email_mailbox VALUES({id},2);");
                let keyword = |name| format!("INSERT INTO email_keyword VALUES({id},'{name}');");
                [
                    Some(hour),
                    (mailboxes & 1 == 0).then_some(out),
                    (mailboxes & 2 != 0).then_some(junk),
                    seen.then(|| keyword("$seen")),
                    flagged.then(|| keyword("$flagged")),
                ]
            })
            .flatten()
            .collect();
        let mut expected: Vec<_> = mail
            .iter()
            .filter(|(_, (hour, mailboxes, seen, flagged))| {
                let has = |keyword| match keyword {
                    "$seen" => *seen,
                    "$flagged" => *flagged,
                    _ => false,
                };
                mailbox.is_none_or(|id| id < 3 && mailboxes & id != 0)
                    && has_keyword.is_none_or(has)
                    && !not_keyword.is_some_and(has)
                    && from_hour.is_none_or(|from| *hour >= from)
                    && before_hour.is_none_or(|before| *hour < before)
            })
            .map(|(id, (hour, ..))| (*hour, *id))
            .collect();
        expected.sort_unstable();
        if !ascending {
            expected.reverse();
        }
        let page: Vec<_> = expected.iter().skip(position).take(limit).map(|row| row.1).collect();
        on_both(|data, source| {
            if let Some((last, _)) = mail.last() {
                put(data, 1, *last, "0", "x'01'");
                data.sql(&format!("BEGIN; {sql} COMMIT;"));
            }
            let position = position.try_into().unwrap();
            let found = data.on(source).query(ALICE, &filter, ascending, position, limit, true);
            let found = found.ok().unwrap();
            assert_eq!(found.ids, page);
            assert_eq!(found.total, i64::try_from(expected.len()).ok());
        });
    }
}

/// So a list never reads a row of `email`, which has the large fields in it.
#[test]
fn the_lists_use_the_index_alone() {
    let data = account(LIMIT);
    put(&data, 1, 300, "i/7", "x'01'");
    let conn = data.connection();
    let plan = |sql: &str, filter: &Filter<'_>| {
        let mut values = filter.values();
        if sql.contains(":limit") {
            values.extend([(":limit", &256 as &dyn rusqlite::ToSql), (":position", &0)]);
        }
        let mut statement = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
        let rows = statement.query_map(&values[..], |row| row.get(3)).unwrap();
        rows.map(Result::unwrap).collect::<Vec<String>>()
    };
    for bits in 0..32_u8 {
        let on = |bit: u8| bits & (1 << bit) != 0;
        let filter = Filter {
            mailbox: on(0).then_some(1),
            has_keyword: on(1).then_some("$seen"),
            not_keyword: on(2).then_some("$draft"),
            from_hour: on(3).then_some(1),
            before_hour: on(4).then_some(9),
        };
        let mut lists = vec![filter.list(false), filter.list(true)];
        if on(0) && !on(3) && !on(4) {
            let plan = plan(&filter.total(), &filter);
            let links = "SEARCH l USING COVERING INDEX em_mb (mailbox_id=?)";
            assert_eq!(plan[0], links, "{plan:?}");
            assert!(!filter.total().contains("email "), "{}", filter.total());
        } else {
            lists.push(filter.total());
        }
        // The index gives the ids in order by itself. Only the statement promises it.
        let order = "ORDER BY e.received_hour DESC, e.id DESC";
        assert!(lists[0].contains(order), "{}", lists[0]);
        assert!(
            lists[1].contains(&order.replace("DESC", "ASC")),
            "{}",
            lists[1]
        );
        for sql in lists {
            let plan = plan(&sql, &filter);
            assert!(!plan.iter().any(|line| line.contains("B-TREE")), "{plan:?}");
            let mail: Vec<_> = plan
                .iter()
                .filter(|line| line.starts_with("SCAN e") || line.starts_with("SEARCH e"))
                .collect();
            assert_eq!(mail.len(), 1, "{plan:?}");
            let index = " e USING COVERING INDEX email_hour";
            assert!(mail[0].contains(index), "{plan:?}");
        }
    }
}

#[test]
fn a_thread_has_its_newest_messages_oldest_first() {
    on_both(|data, source| {
        let store = data.on(source);
        // Two messages in each hour, and the hours fall while the ids rise.
        put(data, 1, 1_027, "1000-i/2", "x'01'");
        data.sql("UPDATE email SET thread_hint=CAST(zeroblob(32) AS BLOB) WHERE id<=1025");
        let mut expected: Vec<i64> = (1..=1_025).collect();
        expected.sort_by_key(|id| (1_000 - id / 2, *id));
        let hint = [0; 32];
        let newest = |most_ids| {
            let found = store.threads(ALICE, &[hint].into(), most(most_ids));
            found.ok().unwrap().remove(0).emails
        };
        assert_eq!(newest(1_025), expected);
        assert_eq!(newest(usize::MAX), expected);
        assert_eq!(newest(1_024), expected[1..]);
        assert_eq!(newest(1), expected[1_024..]);
        data.sql("UPDATE email SET thread_hint=NULL WHERE id=1025");
        assert_eq!(newest(1_024).len(), 1_024);
        // In the order of the hints, and only those that a message has.
        let hints = [
            (1_026, hinted(Edit::Set(OTHER))),
            (1_027, hinted(Edit::Set(HINT))),
        ];
        assert_eq!(set(&store, &hints, &[]).updated, [Ok(()); 2]);
        let found = threads(&store, &[OTHER, [0x33; 32], HINT]);
        assert_eq!(found, [(HINT, vec![1_027]), (OTHER, vec![1_026])]);
        assert_eq!(update(&store, 1_027, hinted(Edit::Clear)), Ok(()));
        assert_eq!(threads(&store, &[HINT]), []);
        assert_eq!(threads(&store, &[]), []);
    });
}

#[test]
fn an_update_gets_the_first_refusal_that_holds() {
    on_both(|data, source| {
        let store = data.on(source);
        deliver(&store, 2);
        let before = marks(data);
        let bad = || moved(&[(77, true)]);
        let done = set(
            &store,
            &[
                (77, bad()),
                (1, bad()),
                (2, bad()),
                (2, moved(&[(1, false)])),
            ],
            &[77, 1, 1],
        );
        let refused = [NotFound, WillDestroy, BadMailboxes, BadMailboxes].map(Err);
        assert_eq!(done.updated, refused);
        // The first destroyed it.
        assert_eq!(done.destroyed, [Err(NotFound), Ok(()), Err(NotFound)]);
        assert_eq!(done.states, [2, 3]);
        assert_eq!(before, "1:1 2:1 /  /  /  / 2 2");
        assert_eq!(marks(data), "2:1 /  /  / 3:1:3 / 2 3");
    });
}

#[test]
fn a_message_stays_in_a_mailbox() {
    on_both(|data, source| {
        let store = data.on(source);
        deliver(&store, 1);
        let to = |mailboxes: &[(i64, bool)]| {
            let done = update(&store, 1, moved(mailboxes));
            (done, emails(&store, &ids([1])).list[0].mailboxes.clone())
        };
        assert_eq!(to(&[(1, false)]), (Err(BadMailboxes), vec![1]));
        assert_eq!(to(&[(1, false), (77, true)]), (Err(BadMailboxes), vec![1]));
        assert_eq!(to(&[(1, false), (2, true)]), (Ok(()), vec![2]));
        assert_eq!(to(&[(1, true), (2, false)]), (Ok(()), vec![1]));
        assert_eq!(to(&[(2, true)]), (Ok(()), vec![1, 2]));
        assert_eq!(
            to(&[(1, false), (2, false)]),
            (Err(BadMailboxes), vec![1, 2])
        );
        // Not there, and one that does not exist: no error.
        assert_eq!(to(&[(77, false)]), (Ok(()), vec![1, 2]));
        assert_eq!(check_log(data), [(2, 1, 2), (3, 1, 2), (4, 1, 2)]);
    });
}

/// The entries of type 2 that are no delivery. No mailbox was logged as changed.
fn check_log(data: &Data) -> Vec<(i64, i64, i64)> {
    check(data);
    let conn = data.connection();
    let sql = "SELECT last_change FROM state WHERE type=1";
    assert_eq!(text(&conn, sql), "2");
    let sql = "SELECT change_id, item_id, op FROM changelog WHERE type=2 AND op<>1 ORDER BY 1";
    let mut statement = conn.prepare(sql).unwrap();
    let rows = statement.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)));
    rows.unwrap().map(Result::unwrap).collect()
}

/// Only damage can leave a message without a mailbox. An update does not go past that, but it can repair it.
#[test]
fn a_message_in_no_mailbox_takes_only_an_update_that_gives_it_one() {
    on_both(|data, source| {
        let store = data.on(source);
        deliver(&store, 1);
        data.sql("DELETE FROM email_mailbox");
        let seen = || marked("$seen", true);
        assert_eq!(update(&store, 1, seen()), Err(BadMailboxes));
        assert_eq!(emails(&store, &ids([1])).list[0].keywords, [""; 0]);
        assert_eq!(update(&store, 1, moved(&[(1, true)])), Ok(()));
        assert_eq!(update(&store, 1, seen()), Ok(()));
        assert_eq!(check_log(data), [(2, 1, 2), (3, 1, 2)]);
    });
}

/// Without the hook of the tests: each refused entry changed keywords and links before it was
/// refused. A hint is written after the last check, so none of them wrote one.
#[test]
fn a_refused_update_takes_back_all_that_it_wrote() {
    on_both(|data, source| {
        let store = data.on(source);
        deliver(&store, 3);
        assert_eq!(update(&store, 2, marked("$draft", true)), Ok(()));
        let done = set(
            &store,
            &[
                (1, marked("$seen", true)),
                // Two keywords and a link are written, and then there is no mailbox 77.
                (
                    2,
                    patch(
                        &[("$seen", true), ("$draft", false)],
                        &[(2, true), (77, true)],
                        Edit::Set(HINT),
                    ),
                ),
                // The keyword is written and the link deleted, and then none is left.
                (
                    2,
                    patch(&[("$flagged", true)], &[(1, false)], Edit::Set(HINT)),
                ),
                (3, marked("$seen", true)),
            ],
            &[],
        );
        let refused = Err(BadMailboxes);
        assert_eq!(done.updated, [Ok(()), refused, refused, Ok(())]);
        // The good ones have the two next changes: no gap.
        assert_eq!(done.states, [4, 6]);
        assert_eq!(check_log(data), [(4, 2, 2), (5, 1, 2), (6, 3, 2)]);
        let left = "1:1 2:1 3:1 / 1:$seen 2:$draft 3:$seen /  / 4:2:2 5:1:2 6:3:2 / 2 6";
        assert_eq!(marks(data), left);
    });
}

#[test]
fn one_update_has_one_entry_in_the_log() {
    on_both(|data, source| {
        let store = data.on(source);
        deliver(&store, 1);
        let four = patch(
            &[("$seen", true), ("$flagged", true)],
            &[(2, true)],
            Edit::Set(HINT),
        );
        let done = set(&store, &[(1, four)], &[]);
        assert_eq!((done.states, done.updated), ([1, 2], vec![Ok(())]));
        assert_eq!(check_log(data), [(2, 1, 2)]);
        // Each kind of key alone is an effect.
        for (at, patch) in (3..).zip([
            marked("$draft", true),
            marked("$draft", false),
            moved(&[(1, false)]),
            moved(&[(1, true)]),
            hinted(Edit::Set(OTHER)),
            hinted(Edit::Clear),
        ]) {
            assert_eq!(set(&store, &[(1, patch)], &[]).states, [at - 1, at]);
        }
        assert_eq!(check_log(data).len(), 7);
    });
}

#[test]
fn an_update_without_effect_succeeds_and_is_not_logged() {
    on_both(|data, source| {
        let store = data.on(source);
        deliver(&store, 2);
        let first = || patch(&[("$seen", true)], &[(2, true)], Edit::Set(HINT));
        assert_eq!(update(&store, 1, first()), Ok(()));
        let before = marks(data);
        let done = set(
            &store,
            &[
                (1, first()),
                (1, moved(&[])),
                (1, marked("$flagged", false)),
                (2, hinted(Edit::Clear)),
                (2, moved(&[(2, false), (1, true)])),
            ],
            &[],
        );
        assert_eq!((done.states, done.updated), ([3, 3], vec![Ok(()); 5]));
        assert_eq!(marks(data), before);
    });
}

#[test]
fn two_callers_that_set_different_keywords_both_win() {
    on_both(|data, source| {
        let store = data.on(source);
        deliver(&store, 1);
        thread::scope(|scope| {
            for keyword in ["$seen", "$flagged", "$answered"] {
                let store = &store;
                scope.spawn(move || {
                    assert_eq!(update(store, 1, marked(keyword, true)), Ok(()));
                });
            }
        });
        let keywords = ["$answered", "$flagged", "$seen"];
        assert_eq!(emails(&store, &ids([1])).list[0].keywords, keywords);
        assert_eq!(check_log(data).len(), 3);
    });
}

#[test]
fn an_old_state_changes_nothing() {
    on_both(|data, source| {
        let store = data.on(source);
        deliver(&store, 3);
        let before = marks(data);
        let update = [(1, marked("$seen", true))];
        let at = |state| EmailSet {
            if_in_state: Some(state),
            update: &update,
            destroy: &[],
        };
        // 2 is the state of the mailboxes.
        for state in [0, 2, 4] {
            let refused = store.set_emails(ALICE, &at(state), |_| -> Option<()> {
                panic!("there is nothing to answer")
            });
            assert_eq!(refused, Err(StoreError::StateMismatch));
            assert_eq!(marks(data), before);
        }
        assert_eq!(try_set(&store, &at(3)).unwrap().states, [3, 4]);
    });
}

/// An old state, and ids that no message has.
#[test]
fn nothing_is_destroyed() {
    on_both(|data, source| {
        let mut store = data.on(source);
        deliver(&store, 3);
        let seen = hook(&mut store, |_, _| Ok(()));
        let tables = || {
            let conn = data.connection();
            let sql = "SELECT name FROM sqlite_schema WHERE type='table' ORDER BY 1";
            let mut names = conn.prepare(sql).unwrap();
            let names = names.query_map([], |row| row.get(0)).unwrap();
            let mut all = Vec::new();
            for name in names.map(Result::unwrap).collect::<Vec<String>>() {
                let mut statement = conn.prepare(&format!("SELECT * FROM {name}")).unwrap();
                let columns = statement.column_count();
                let mut rows = statement.query([]).unwrap();
                while let Some(row) = rows.next().unwrap() {
                    let values = (0..columns).map(|at| row.get(at).unwrap());
                    all.push((name.clone(), values.collect::<Vec<Value>>()));
                }
            }
            let names = data.files().0;
            let paths = AccountPaths::new(&data.0, ALICE);
            let blob = |name: String| {
                let id = crate::names::blob_id(name.as_ref()).unwrap();
                fs::read(paths.blob(id).file).unwrap()
            };
            (all, names.into_iter().map(blob).collect::<Vec<_>>())
        };
        let before = tables();
        assert!(before.0.len() > 10);
        let done = set(&store, &[(2, marked("$seen", false))], &[77, -1, 0]);
        assert_eq!(done.updated, [Ok(())]);
        assert_eq!(done.destroyed, [NotFound; 3].map(Err));
        assert_eq!(done.states, [3, 3]);
        let old = EmailSet {
            if_in_state: Some(2),
            update: &[],
            destroy: &[1, 2, 3],
        };
        assert_eq!(try_set(&store, &old), Err(StoreError::StateMismatch));
        assert!(tables() == before, "something changed");
        // Nothing was destroyed, so there is nothing to shred.
        let steps = take(&seen);
        assert!(!steps.contains(&Step::DropBlob) && !steps.contains(&Step::Checkpoint));
    });
}

/// What a shredded message may look like. A list goes by the links, and does not look (ruling C1).
#[test]
fn a_message_without_its_key_is_not_there() {
    on_both(|data, source| {
        let store = data.on(source);
        deliver(&store, 2);
        let hints = [1, 2].map(|id| (id, hinted(Edit::Set(HINT))));
        assert_eq!(set(&store, &hints, &[]).updated, [Ok(()); 2]);
        data.sql("UPDATE email SET pkesk=NULL WHERE id=1");
        for (pkesk, envelope) in [(true, true), (false, false)] {
            let found = store.emails(ALICE, &ids([1, 2]), pkesk, envelope, ANSWER);
            let found: Vec<_> = found.ok().unwrap().list.iter().map(|m| m.id).collect();
            assert_eq!(found, [2]);
        }
        // Its envelope does not count: 21 bytes are 28 characters, and 12 are 16.
        assert_eq!(count(&store, &[1, 2], 44), Ok(1));
        assert_eq!(threads(&store, &[HINT]), [(HINT, vec![2])]);
        let done = set(&store, &[(1, marked("$seen", true))], &[1]);
        assert_eq!(
            (done.updated, done.destroyed),
            (vec![Err(NotFound)], vec![Err(NotFound)])
        );
        let message = store.message(ALICE, 1).ok().unwrap();
        assert_eq!((message.pkesk, message.envelope), (None, ENVELOPE.to_vec()));
        assert_eq!((message.size_bytes, message.mailboxes), (76, vec![1]));
        assert_eq!(list(&store, &ALL), [2, 1]);
        data.sql("DELETE FROM email_mailbox WHERE email_id=1");
        assert_eq!(list(&store, &ALL), [2]);
    });
}

#[test]
fn a_call_has_at_most_256_of_each() {
    on_both(|data, source| {
        let mut store = data.on(source);
        deliver(&store, 1);
        let before = marks(data);
        let seen = hook(&mut store, |_, _| Ok(()));
        let keywords: Vec<_> = (0..257).map(|n| format!("k{n}")).collect();
        let named = |count: usize| EmailPatch {
            keywords: keywords[..count].iter().map(|k| (&k[..], false)).collect(),
            ..moved(&[])
        };
        let linked = |count: i64| EmailPatch {
            mailboxes: (100..100 + count).map(|id| (id, false)).collect(),
            ..moved(&[])
        };
        let hint = |n: u16| {
            let mut hint = [0; 32];
            hint[..2].copy_from_slice(&n.to_be_bytes());
            hint
        };
        // Neither the state nor an id that is not there comes before it.
        let call = |update: &[(i64, EmailPatch<'_>)], destroy: &[i64], if_in_state| {
            let set = EmailSet {
                if_in_state,
                update,
                destroy,
            };
            try_set(&store, &set).map(|done| done.updated.len() + done.destroyed.len())
        };
        let too_large = StoreError::TooLarge;
        for (count, state, expected) in [(256, None, Ok(())), (257, Some(77), Err(too_large))] {
            let several = i64::from(count);
            let found = store.emails(ALICE, &ids(1..=several), false, false, 0);
            assert_eq!(found.map(|_| ()), expected);
            let found = store.threads(ALICE, &(0..count).map(hint).collect(), most(1));
            assert_eq!(found.map(|_| ()), expected);
            let entries = expected.map(|()| usize::from(count));
            let destroy: Vec<_> = (100..99 + several).collect();
            assert_eq!(call(&[(1, moved(&[]))], &destroy, state), entries);
            // In the first patch, and in the second.
            let two = expected.map(|()| 2).map_err(|_| StoreError::TooManyKeys);
            let few = || (1, moved(&[]));
            for keywords in [true, false] {
                let many = || {
                    if keywords {
                        named(count.into())
                    } else {
                        linked(several)
                    }
                };
                assert_eq!(call(&[(1, many()), few()], &[], state), two);
                assert_eq!(call(&[few(), (1, many())], &[], state), two);
            }
            assert_eq!(take(&seen).is_empty(), expected.is_err());
        }
        assert_eq!(marks(data), before);
    });
}

fn seen_and(keyword: &str, set: bool) -> EmailPatch<'_> {
    EmailPatch {
        keywords: BTreeMap::from([("$seen", true), (keyword, set)]),
        ..moved(&[])
    }
}

#[test]
fn a_keyword_has_1_to_255_bytes() {
    on_both(|data, source| {
        let mut store = data.on(source);
        deliver(&store, 1);
        let before = marks(data);
        let seen = hook(&mut store, |_, _| Ok(()));
        for length in [0, 256] {
            let keyword = "k".repeat(length);
            for value in [true, false] {
                let refused = EmailSet {
                    if_in_state: Some(77),
                    update: &[(1, marked("$seen", true)), (77, seen_and(&keyword, value))],
                    destroy: &[],
                };
                let refused = try_set(&store, &refused);
                assert_eq!(refused, Err(StoreError::KeywordLength));
            }
        }
        assert_eq!(take(&seen), []);
        assert_eq!(marks(data), before);
        for length in [1, 255] {
            let keyword = "k".repeat(length);
            assert_eq!(update(&store, 1, seen_and(&keyword, true)), Ok(()));
            let has = Filter {
                has_keyword: Some(&keyword),
                ..ALL
            };
            assert_eq!(list(&store, &has), [1]);
        }
    });
}

/// One call with entries of each kind, some of them refused, one of those after it wrote.
fn whole(store: &AccountStore, if_in_state: Option<i64>) -> Result<Done, StoreError> {
    let update = [
        (
            1,
            patch(
                &[("$seen", true)],
                &[(1, false), (2, true)],
                Edit::Set(HINT),
            ),
        ),
        (2, patch(&[("$seen", true)], &[(1, false)], Edit::Set(HINT))),
        (2, marked("$flagged", true)),
    ];
    let set = EmailSet {
        if_in_state,
        update: &update,
        destroy: &[9, 3],
    };
    try_set(store, &set)
}

fn whole_done() -> Done {
    Done {
        states: [3, 6],
        updated: vec![Ok(()), Err(BadMailboxes), Ok(())],
        destroyed: vec![Err(NotFound), Ok(())],
    }
}

const BEFORE: &str = "1:1 2:1 3:1 /  /  /  / 2 3";
const AFTER: &str = "1:2 2:1 / 1:$seen 2:$flagged / 1:11 / 4:1:2 5:2:2 6:3:3 / 2 6";
/// Its steps in a settled account.
const SET_STEPS: [Step; 26] = [
    Step::Begin,
    Step::Begun,
    Step::Entry,
    Step::Link,
    Step::Email,
    Step::State,
    Step::Log,
    Step::EndEntry,
    Step::Entry,
    Step::Link,
    Step::EndEntry,
    Step::Entry,
    Step::Link,
    Step::Email,
    Step::State,
    Step::Log,
    Step::EndEntry,
    Step::Entry,
    Step::EndEntry,
    Step::Entry,
    Step::Email,
    Step::Charge,
    Step::State,
    Step::Log,
    Step::EndEntry,
    Step::Answer,
];
/// What follows the commit when one message was destroyed: its file goes, and only then the log is emptied.
const SHRED: [Step; 6] = [
    Step::Ask,
    Step::Begin,
    Step::Begun,
    Step::DropBlob,
    Step::RollBack,
    Step::Checkpoint,
];

fn with_three() -> Data {
    let data = account(1_000);
    deliver(&data.on(0), 3);
    assert_eq!(marks(&data), BEFORE);
    data
}

#[test]
fn the_answer_is_written_before_the_commit() {
    on_both(|_, source| {
        let data = with_three();
        let mut store = data.on(source);
        drop(store.writer(ALICE).unwrap());
        let seen = hook(&mut store, |_, _| Ok(()));
        assert_eq!(whole(&store, Some(3)), Ok(whole_done()));
        let mut steps = SET_STEPS.to_vec();
        steps.extend([Step::Commit, Step::Committed]);
        steps.extend(SHRED);
        assert_eq!(take(&seen), steps);
        assert_eq!(marks(&data), AFTER);
        // Nothing is done without an answer, and nobody else sees it before.
        let update = [(1, marked("$draft", true))];
        let set = EmailSet {
            if_in_state: None,
            update: &update,
            destroy: &[],
        };
        let none = store.set_emails(ALICE, &set, |done| {
            assert_eq!(copy(done).states, [6, 7]);
            assert_eq!(marks(&data), AFTER);
            None::<()>
        });
        assert_eq!(none, Ok(None));
        assert_eq!(marks(&data), AFTER);
        assert!(store.is_settled(ALICE));
        assert_eq!(check(&data), 2);
    });
}

/// Stops a process at every step. This shows nothing about a power cut: what the process wrote reaches the
/// disk all the same.
#[test]
fn a_crash_at_every_step_leaves_the_whole_set_or_none() {
    if let Some(([source, last], data)) = given() {
        let mut store = data.on(source);
        at_step(&mut store, last, || std::process::abort());
        assert_eq!(whole(&store, None), Ok(whole_done()));
        return;
    }
    let test = "email::a_crash_at_every_step_leaves_the_whole_set_or_none";
    // The checkpoint comes first, because the process is new, then the two of the commit, then the shredding.
    let count = SET_STEPS.len() + 3 + SHRED.len();
    on_both(|_, source| {
        for step in 0..=count {
            let data = with_three();
            let ended = child(test, &format!("{source}:{step}:{}", data.0.display()));
            if step == count {
                assert!(ended.status.success(), "a step is not covered: {ended:?}");
                assert!(String::from_utf8_lossy(&ended.stdout).contains("1 passed"));
            } else {
                assert_eq!(ended.status.signal(), Some(SIGABRT), "{ended:?}");
            }
            // From `Committed` on.
            let stored = step >= SET_STEPS.len() + 2;
            let left = if stored { AFTER } else { BEFORE };
            assert_eq!(marks(&data), left, "step {step}");
            // A new process goes on from there.
            let again = whole(&data.on(source), Some(3));
            if stored {
                assert_eq!(again, Err(StoreError::StateMismatch));
            } else {
                assert_eq!(again, Ok(whole_done()));
            }
            assert_eq!(marks(&data), AFTER, "step {step}");
            // A crash after the commit can leave the file of the destroyed message.
            let swept = sweep(&data.on(source));
            assert!(matches!(swept, Sweeping::Done { .. }), "step {step}");
            assert_eq!(check(&data), 2, "step {step}");
        }
    });
}

#[test]
fn an_error_at_every_step_leaves_the_whole_set_or_none() {
    on_both(|_, source| {
        // The full disk is one of the failures of a commit that say nothing about its outcome.
        for error in [BROKEN, StoreError::NoSpace] {
            let commit = SET_STEPS.len() + 1;
            let count = commit + 2 + SHRED.len();
            for step in 0..count {
                let data = with_three();
                let mut store = data.on(source);
                at_step(&mut store, step, move || error);
                // `Commit` and `Committed` leave the outcome unknown. After them the destroy is done, and said to be.
                let (expected, settled) = if step < commit {
                    (Err(error), step > 0)
                } else if step <= commit + 1 {
                    (Err(StoreError::CommitFailed), false)
                } else {
                    // Only the checkpoint itself is owed if it fails.
                    (Ok(whole_done()), step + 1 < count)
                };
                assert_eq!(whole(&store, None), expected, "step {step}");
                assert_eq!(store.is_settled(ALICE), settled, "step {step}");
                let stored = step > commit;
                let left = if stored { AFTER } else { BEFORE };
                assert_eq!(marks(&data), left, "step {step}");
                let seen = hook(&mut store, |_, _| Ok(()));
                let listed = 3 - usize::from(stored);
                assert_eq!(emails(&store, &ids(1..=9)).list.len(), listed);
                let settles = take(&seen).first() == Some(&Step::Checkpoint);
                assert_eq!(settles, !settled, "step {step}");
                if !stored {
                    assert_eq!(whole(&store, None), Ok(whole_done()), "step {step}");
                }
                assert_eq!(marks(&data), AFTER, "step {step}");
            }
        }
    });
}

/// `SQLite` refuses this commit itself.
#[test]
fn a_set_whose_commit_is_refused_is_not_done() {
    on_both(|_, source| {
        let data = with_three();
        let mut store = data.on(source);
        hook(&mut store, |step, conn| {
            if step == Step::Commit {
                conn.unwrap().execute_batch(
                    "PRAGMA defer_foreign_keys=ON; INSERT INTO email_mailbox VALUES(77,77)",
                )?;
            }
            Ok(())
        });
        assert_eq!(whole(&store, None), Err(StoreError::CommitFailed));
        assert!(!store.is_settled(ALICE));
        assert_eq!(marks(&data), BEFORE);
    });
}

/// The steps of a call that destroys one message, after the checkpoint of a new process.
const DESTROY_STEPS: [Step; 11] = [
    Step::Begin,
    Step::Begun,
    Step::Entry,
    Step::Email,
    Step::Charge,
    Step::State,
    Step::Log,
    Step::EndEntry,
    Step::Answer,
    Step::Commit,
    Step::Committed,
];

fn destroy(store: &AccountStore, ids: &[i64]) -> Vec<Result<(), EmailRefused>> {
    set(store, &[], ids).destroyed
}

fn used(data: &Data) -> i64 {
    let used = text(&data.connection(), "SELECT used_bytes FROM quota");
    used.parse().unwrap()
}

/// Whether any file of the account, the database and its log among them, holds the bytes that every `pkesk`,
/// envelope and routing of these tests start with.
fn holds_marker(data: &Data) -> bool {
    let has = |bytes: &[u8]| {
        bytes
            .windows(MARKER.len())
            .any(|at| at == MARKER.as_bytes())
    };
    everything(data, ALICE).iter().any(|(_, bytes)| has(bytes))
}

fn log_file(data: &Data) -> Vec<u8> {
    let mut path = data.file().into_os_string();
    path.push("-wal");
    fs::read(path).unwrap_or_default()
}

/// A push handle is no part of a message: a destroy takes none away (card T26c1).
#[test]
fn a_destroy_leaves_the_push_handles() {
    on_both(|data, source| {
        let store = data.on(source);
        deliver(&store, 2);
        let devices = [[1; 16], [2; 16]];
        for device in devices {
            let handle = PushHandle::new(&[device[0]; 32]);
            let set = store.set_push_handle(ALICE, device, &handle, 77, &devices);
            assert_eq!(set, Ok(()));
        }
        assert_eq!(destroy(&store, &[1]), [Ok(())]);
        for device in devices {
            let held = store.push_handle(ALICE, device).ok().unwrap();
            // A handle has no `Debug` (INV-7).
            assert!(held == Some(PushHandle::new(&[device[0]; 32])));
        }
    });
}

#[test]
fn destroy_removes_row_links_keywords_and_blob() {
    on_both(|data, source| {
        let store = data.on(source);
        deliver(&store, 2);
        for id in [1, 2] {
            let full = patch(&[("$seen", true)], &[(2, true)], Edit::Set(HINT));
            assert_eq!(update(&store, id, full), Ok(()));
        }
        let second = emails(&store, &ids([2])).list[0].blob_id;
        assert_eq!(destroy(&store, &[1]), [Ok(())]);
        let conn = data.connection();
        for sql in [
            "SELECT count(*) FROM email WHERE id=1",
            "SELECT count(*) FROM email_mailbox WHERE email_id=1",
            "SELECT count(*) FROM email_keyword WHERE email_id=1",
        ] {
            assert_eq!(text(&conn, sql), "0", "{sql}");
        }
        assert_eq!(
            marks(data),
            "2:1 2:2 / 2:$seen / 2:11 / 3:1:2 4:2:2 5:1:3 / 2 5"
        );
        assert_eq!(emails(&store, &ids([2])).list[0].blob_id.0, second.0);
        assert_eq!(check(data), 1);
    });
}

#[test]
fn destroy_gives_back_exactly_size_bytes() {
    on_both(|data, source| {
        let store = data.on(source);
        assert_eq!(
            send(&store, 1, b"a longer body"),
            Inserted::Committed(PushHandles::default())
        );
        assert_eq!(
            send(&store, 2, b"body"),
            Inserted::Committed(PushHandles::default())
        );
        // The smaller one is destroyed: a charge given back twice stays above zero, and is seen.
        let before = used(data);
        let size = text(
            &data.connection(),
            "SELECT size_bytes FROM email WHERE id=2",
        );
        assert_eq!(destroy(&store, &[2]), [Ok(())]);
        assert_eq!(before - used(data), size.parse::<i64>().unwrap());
        // No wrong charge, and nothing left for it.
        assert_eq!(sweep(&store), done(0));
        assert_eq!(check(data), 1);
    });
}

#[test]
fn destroy_is_logged_once_and_changes_has_it() {
    on_both(|data, source| {
        let store = data.on(source);
        deliver(&store, 3);
        let since = |since| {
            let changes = store.changes(ALICE, ItemType::EncryptedEmail, since, most(9));
            let changes = changes.ok().unwrap();
            let rows = changes.rows.iter();
            let rows: Vec<_> = rows.map(|c| (c.change_id, c.item_id, c.op)).collect();
            (changes.last_change, rows)
        };
        assert_eq!(destroy(&store, &[2]), [Ok(())]);
        assert_eq!(since(3), (4, vec![(4, 2, 3)]));
        assert_eq!(destroy(&store, &[1, 3]), [Ok(()); 2]);
        assert_eq!(since(4), (6, vec![(5, 1, 3), (6, 3, 3)]));
        assert_eq!(check(data), 0);
    });
}

#[test]
fn an_id_twice_in_destroy_is_destroyed_once() {
    on_both(|data, source| {
        let store = data.on(source);
        deliver(&store, 2);
        let before = used(data);
        let done = set(&store, &[], &[1, 1]);
        assert_eq!(done.destroyed, [Ok(()), Err(NotFound)]);
        assert_eq!(done.states, [2, 3]);
        assert_eq!(used(data) * 2, before);
        assert_eq!(marks(data), "2:1 /  /  / 3:1:3 / 2 3");
        assert_eq!(check(data), 1);
    });
}

#[test]
fn a_destroyed_message_is_in_no_query_thread_get_or_blob() {
    on_both(|data, source| {
        let store = data.on(source);
        deliver(&store, 2);
        for id in [1, 2] {
            let full = patch(&[("$seen", true)], &[], Edit::Set(HINT));
            assert_eq!(update(&store, id, full), Ok(()));
        }
        let blob = emails(&store, &ids([1])).list[0].blob_id;
        assert_eq!(destroy(&store, &[1]), [Ok(())]);
        let filters = [
            ALL,
            Filter {
                mailbox: Some(1),
                ..ALL
            },
            Filter {
                has_keyword: Some("$seen"),
                ..ALL
            },
        ];
        for filter in filters {
            let found = store.query(ALICE, &filter, false, 0, 9, true);
            let found = found.ok().unwrap();
            assert_eq!((found.ids, found.total), (vec![2], Some(1)));
        }
        assert_eq!(threads(&store, &[HINT]), [(HINT, vec![2])]);
        assert_eq!(count(&store, &[1, 2], ANSWER), Ok(1));
        let gone = Some(StoreError::NoSuchMessage);
        assert_eq!(store.message(ALICE, 1).err(), gone);
        assert_eq!(store.blob(ALICE, blob).err(), Some(StoreError::NoSuchBlob));
    });
}

/// Stops a process at every step, as above.
#[test]
fn a_crash_at_each_step_leaves_the_message_whole_or_destroyed() {
    if let Some(([source, last], data)) = given() {
        let mut store = data.on(source);
        at_step(&mut store, last, || std::process::abort());
        assert_eq!(destroy(&store, &[1]), [Ok(())]);
        return;
    }
    let test = "email::a_crash_at_each_step_leaves_the_message_whole_or_destroyed";
    let count = 1 + DESTROY_STEPS.len() + SHRED.len();
    on_both(|_, source| {
        for step in 0..=count {
            let data = with_three();
            let ended = child(test, &format!("{source}:{step}:{}", data.0.display()));
            if step == count {
                assert!(ended.status.success(), "a step is not covered: {ended:?}");
                assert!(String::from_utf8_lossy(&ended.stdout).contains("1 passed"));
            } else {
                assert_eq!(ended.status.signal(), Some(SIGABRT), "{ended:?}");
            }
            // `Committed` is the last of `DESTROY_STEPS`, one place later for the checkpoint.
            let destroyed = step >= DESTROY_STEPS.len();
            let store = data.on(source);
            // `now` is two hours on: a file that no row names goes, and a named one that is missing is found.
            let swept = sweep(&store);
            assert!(matches!(swept, Sweeping::Done { .. }), "step {step}");
            assert_eq!(check(&data), 3 - usize::from(destroyed), "step {step}");
            let there = store.message(ALICE, 1).is_ok();
            assert_eq!(there, !destroyed, "step {step}");
        }
    });
}

#[test]
fn an_error_after_the_commit_changes_no_answer() {
    on_both(|_, source| {
        for (at, step) in SHRED.iter().enumerate() {
            let data = with_three();
            let mut store = data.on(source);
            drop(store.writer(ALICE).unwrap());
            at_step(&mut store, DESTROY_STEPS.len() + at, || BROKEN);
            assert_eq!(destroy(&store, &[1]), [Ok(())], "{step:?}");
            // The file stays unless the deletion was reached. A sweep takes it.
            let stays = at < 4;
            assert_eq!(data.files().0.len(), 2 + usize::from(stays), "{step:?}");
            assert_eq!(store.is_settled(ALICE), *step != Step::Checkpoint);
            assert_eq!(sweep(&store), done(u64::from(stays)), "{step:?}");
            assert!(store.is_settled(ALICE));
            assert_eq!(check(&data), 2);
        }
        // One file that cannot be deleted does not keep the others.
        let data = with_three();
        let mut store = data.on(source);
        let second = data.files().0.len() - 1;
        let blob = emails(&store, &ids([2])).list[0].blob_id;
        let file = AccountPaths::new(&data.0, ALICE).blob(blob).file;
        fail_at(&mut store, &[Step::DropBlob], BROKEN);
        assert_eq!(destroy(&store, &[1, 2]), [Ok(()); 2]);
        assert!(!file.exists());
        assert_eq!(data.files().0.len(), second);
        assert_eq!(sweep(&store), done(1));
        assert_eq!(check(&data), 1);
    });
}

#[test]
fn destroy_of_a_message_whose_file_is_missing_gives_the_charge_back() {
    on_both(|data, source| {
        let store = data.on(source);
        deliver(&store, 1);
        let blob = emails(&store, &ids([1])).list[0].blob_id;
        fs::remove_file(AccountPaths::new(&data.0, ALICE).blob(blob).file).unwrap();
        assert!(used(data) > 0);
        assert_eq!(destroy(&store, &[1]), [Ok(())]);
        assert_eq!(used(data), 0);
        assert!(store.is_settled(ALICE));
        assert_eq!(sweep(&store), done(0));
        assert_eq!(check(data), 0);
    });
}

/// A source that gives no writer while the flag is set.
struct Refusing<S>(S, Arc<AtomicBool>);

impl<S: Databases> Databases for Refusing<S> {
    fn writer(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        if self.1.load(Ordering::Relaxed) {
            Err(LeaseError::Busy)
        } else {
            self.0.writer(a)
        }
    }

    fn reader(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        self.0.reader(a)
    }
}

#[test]
fn a_writer_that_cannot_be_had_after_the_commit_leaves_the_checkpoint_owed() {
    on_both(|_, source| {
        let data = with_three();
        let refuse = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&refuse);
        let path = data.0.clone();
        let mut store = match source {
            0 => data.store(Refusing(OneAtATime { data: path }, flag)),
            _ => data.store(Refusing(KeepsOpen::new(path), flag)),
        };
        let flag = Arc::clone(&refuse);
        hook(&mut store, move |step, _| {
            if step == Step::Committed {
                flag.store(true, Ordering::Relaxed);
            }
            Ok(())
        });
        assert_eq!(destroy(&store, &[1]), [Ok(())]);
        assert!(!store.is_settled(ALICE));
        refuse.store(false, Ordering::Relaxed);
        let seen = hook(&mut store, |_, _| Ok(()));
        assert_eq!(count(&store, &[1, 2], ANSWER), Ok(1));
        assert_eq!(take(&seen)[0], Step::Checkpoint);
    });
}

#[test]
fn a_reader_holds_the_log_and_destroy_still_answers() {
    on_both(|data, source| {
        let mut store = data.hasty(source);
        deliver(&store, 2);
        let blocker = data.blocker();
        assert_eq!(destroy(&store, &[1]), [Ok(())]);
        assert_eq!(data.files().0.len(), 1, "the file waits for no checkpoint");
        assert!(!store.is_settled(ALICE));
        // Reads and writes, a repeat of a delivery among them.
        assert_eq!(count(&store, &[2], ANSWER), Err(StoreError::Busy));
        let refused = EmailSet {
            if_in_state: None,
            update: &[],
            destroy: &[2],
        };
        assert_eq!(try_set(&store, &refused), Err(StoreError::Busy));
        for id in [2, 3] {
            assert_eq!(send(&store, id, b"body"), Inserted::Busy);
        }
        drop(blocker);
        let seen = hook(&mut store, |_, _| Ok(()));
        assert_eq!(count(&store, &[1, 2], ANSWER), Ok(1));
        assert_eq!(take(&seen)[0], Step::Checkpoint);
        assert_eq!(log_file(data), b"");
        assert_eq!(check(data), 1);
    });
}

#[test]
fn a_crash_before_the_checkpoint_is_made_good_at_the_next_use() {
    if let Some(([source], data)) = given() {
        // While another connection is open, closing one does not empty the log.
        let held = data.connection();
        assert_eq!(text(&held, "SELECT count(*) FROM email"), "0");
        let mut store = data.on(source);
        assert_eq!(
            send(&store, 1, b"body"),
            Inserted::Committed(PushHandles::default())
        );
        hook(&mut store, |step, _| {
            if step == Step::Checkpoint {
                std::process::abort();
            }
            Ok(())
        });
        destroy(&store, &[1]);
        return;
    }
    let test = "email::a_crash_before_the_checkpoint_is_made_good_at_the_next_use";
    on_both(|data, source| {
        let ended = child(test, &format!("{source}:{}", data.0.display()));
        assert_eq!(ended.status.signal(), Some(SIGABRT), "{ended:?}");
        let marker = |bytes: &[u8]| {
            bytes
                .windows(MARKER.len())
                .any(|at| at == MARKER.as_bytes())
        };
        assert!(marker(&log_file(data)), "the bytes are not in the log");
        let store = data.on(source);
        assert_eq!(count(&store, &[1], ANSWER), Ok(0));
        assert!(!holds_marker(data));
    });
}

#[test]
fn no_byte_of_pkesk_or_envelope_is_in_database_or_log_after_the_checkpoint() {
    on_both(|data, source| {
        let store = data.on(source);
        deliver(&store, 2);
        // Long enough for pages of their own.
        data.sql(
            "UPDATE email SET pkesk=CAST(replace(hex(zeroblob(600)),'00','xyzzy-marker') AS BLOB),
                 envelope=CAST(replace(hex(zeroblob(900)),'00','xyzzy-marker') AS BLOB) WHERE id=2",
        );
        assert_eq!(count(&store, &[1, 2], ANSWER), Ok(2));
        assert!(holds_marker(data));
        assert_eq!(destroy(&store, &[1, 2]), [Ok(()); 2]);
        assert!(!holds_marker(data));
    });
}

#[test]
fn a_repeat_delivery_of_a_destroyed_message_is_acked_and_stores_nothing() {
    on_both(|data, source| {
        let store = data.on(source);
        deliver(&store, 1);
        assert_eq!(destroy(&store, &[1]), [Ok(())]);
        assert_eq!(send(&store, 1, b"body"), Inserted::StoredAlready);
        assert_eq!(check(data), 0);
        assert_eq!(used(data), 0);
    });
}

#[test]
fn a_set_that_is_not_committed_deletes_no_file() {
    on_both(|_, source| {
        let data = with_three();
        let files = data.files();
        let mut store = data.on(source);
        drop(store.writer(ALICE).unwrap());
        let seen = hook(&mut store, |_, _| Ok(()));
        let set = |if_in_state| EmailSet {
            if_in_state,
            update: &[],
            destroy: &[1],
        };
        let old = try_set(&store, &set(Some(2)));
        assert_eq!(old, Err(StoreError::StateMismatch));
        let none = store.set_emails(ALICE, &set(None), |_| None::<()>);
        assert_eq!(none, Ok(None));
        // Nothing was committed, so there is nothing to shred.
        let steps = take(&seen);
        assert!(!steps.contains(&Step::DropBlob) && !steps.contains(&Step::Checkpoint));
        assert!(store.is_settled(ALICE));
        // `Committed`: it took effect, and the store does not know it. The sweep has the file.
        for step in [Step::Commit, Step::Committed] {
            fail_at(&mut store, &[step], BROKEN);
            let failed = try_set(&store, &set(None));
            assert_eq!(failed, Err(StoreError::CommitFailed), "{step:?}");
            assert_eq!(data.files(), files, "{step:?}");
        }
        assert_eq!(sweep(&store), done(1));
        assert_eq!(check(&data), 2);
    });
}

/// A client that takes `new_state` for its own, where nothing came between, hears of every delivery.
#[test]
fn no_delivery_beside_a_set_is_missed() {
    on_both(|data, source| {
        let store = data.on(source);
        deliver(&store, 2);
        let created = |since: &mut i64, heard: &mut BTreeSet<i64>| {
            let changes = store.changes(ALICE, ItemType::EncryptedEmail, *since, most(1_000));
            let changes = changes.ok().unwrap();
            heard.extend(changes.rows.iter().filter(|c| c.op == 1).map(|c| c.item_id));
            *since = changes.last_change;
        };
        let (mut since, mut heard) = (0, BTreeSet::new());
        created(&mut since, &mut heard);
        thread::scope(|scope| {
            let deliveries = scope.spawn(|| {
                for id in 3..=22 {
                    assert_eq!(
                        send(&store, id, b"body"),
                        Inserted::Committed(PushHandles::default())
                    );
                }
            });
            let mut on = false;
            while !deliveries.is_finished() {
                on = !on;
                let update = [
                    (1, marked("$seen", on)),
                    (77, moved(&[])),
                    (2, marked("$seen", on)),
                ];
                let [old, new] = set(&store, &update, &[]).states;
                assert_eq!(new, old + 2);
                if since == old {
                    since = new;
                } else {
                    created(&mut since, &mut heard);
                }
            }
        });
        created(&mut since, &mut heard);
        assert_eq!(heard.len(), 22);
        assert_eq!(check(data), 22);
    });
}

#[derive(Clone, Debug)]
enum Act {
    Deliver(Role),
    AddMailbox,
    DestroyMailbox(i64),
    Update(
        i64,
        Vec<(&'static str, bool)>,
        Vec<(i64, bool)>,
        Option<bool>,
    ),
}

fn act() -> impl Strategy<Value = Act> {
    let keyword = prop::sample::select(vec!["$seen", "$flagged"]);
    let keywords = prop::collection::vec((keyword, any::<bool>()), 0..3);
    let mailboxes = prop::collection::vec((1..6_i64, any::<bool>()), 0..4);
    prop_oneof![
        any::<bool>().prop_map(|junk| Act::Deliver(if junk { Role::Junk } else { Role::Inbox })),
        Just(Act::AddMailbox),
        (1..6_i64).prop_map(Act::DestroyMailbox),
        (1..9_i64, keywords, mailboxes, any::<Option<bool>>())
            .prop_map(|(id, keywords, mailboxes, hint)| Act::Update(id, keywords, mailboxes, hint)),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn any_mix_of_calls_leaves_a_whole_account(acts in prop::collection::vec(act(), 1..24)) {
        on_both(|data, source| {
            let store = data.on(source);
            let mut messages = 0_u8;
            for act in &acts {
                match act {
                    Act::Deliver(role) => {
                        messages += 1;
                        let mail = Mail { role: *role, ..mail(messages, b"body") };
                        assert_eq!(mail.send(&store, &mut &b"body"[..]), Inserted::Committed(PushHandles::default()));
                    }
                    Act::AddMailbox => {
                        let set = MailboxSet { create: &[named(b"x")], ..NOTHING };
                        assert_eq!(store.set_mailboxes(ALICE, &set, |_| Some(())), Ok(Some(())));
                    }
                    Act::DestroyMailbox(id) => {
                        let set = MailboxSet { destroy: &[*id], ..NOTHING };
                        assert_eq!(store.set_mailboxes(ALICE, &set, |_| Some(())), Ok(Some(())));
                    }
                    Act::Update(id, keywords, mailboxes, hint) => {
                        let hint = match hint {
                            None => Edit::Keep,
                            Some(false) => Edit::Clear,
                            Some(true) => Edit::Set(HINT),
                        };
                        let sql = format!("SELECT count(*) FROM email WHERE id={id}");
                        let there = text(&data.connection(), &sql) == "1";
                        let before = marks(data);
                        let done = set(&store, &[(*id, patch(keywords, mailboxes, hint))], &[]);
                        let changed = marks(data) != before;
                        // One change if something is another now, and none otherwise.
                        assert_eq!(done.states[1] - done.states[0], i64::from(changed));
                        assert!(done.updated[0].is_ok() || !changed);
                        assert_eq!(done.updated[0] == Err(NotFound), !there);
                    }
                }
            }
            assert_eq!(check(data), messages.into());
        });
    }
}
