//! *Due*, *begin*, *read* and *settle* (card T25b2), on real files and on both sources. The rows are made with
//! the calls themselves.

use rusqlite::types::Value;

use super::super::super::outbound::{Begin, OutboundRow, OutboundState, Settle};
use super::super::super::submission::{NewSubmission, SubmissionRefused, SubmissionSet};
use super::*;
use crate::OutboundQueue;

/// In seconds since 1970. It is in 2096, so no upload here expires by the real clock.
const NOW: i64 = 4_000_000_000;

fn at(seconds: i64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(seconds.try_into().unwrap())
}

fn open_queue(store: AccountStore) -> (Arc<AccountStore>, OutboundQueue) {
    let store = Arc::new(store);
    let queue = OutboundQueue::made_by_vault_core(Arc::clone(&store));
    (store, queue)
}

/// The submission `[n; 16]` of an account: its blob has this name and these bytes, and its key is `[n; 32]`.
fn create(store: &AccountStore, a: AccountUuid, n: u8, mut body: &[u8], hold: Option<i64>) {
    let blob = BlobId([n; 16]);
    let mut budget = Budget::new(100);
    store
        .add_upload(a, blob, &mut body, &mut budget, i64::MAX)
        .unwrap();
    let new = NewSubmission {
        id: [n; 16],
        blob,
        key_id: [n; 32],
        key_is_valid: true,
        recipients: 1,
        hold_until: hold,
    };
    let set = SubmissionSet {
        create: &[new],
        cancel: &[],
        now: at(NOW),
    };
    let made = store.set_submissions(a, &set, |done| Some(done.created[0].is_ok()));
    assert_eq!(made, Ok(Some(true)));
}

fn cancel(store: &AccountStore, n: u8) -> Result<(), SubmissionRefused> {
    let set = SubmissionSet {
        create: &[],
        cancel: &[[n; 16]],
        now: at(NOW),
    };
    let done = store.set_submissions(ALICE, &set, |done| Some(done.canceled[0]));
    done.unwrap().unwrap()
}

fn begin(queue: &OutboundQueue, n: u8, step: Begin) -> Result<bool, StoreError> {
    queue.begin(ALICE, [n; 16], step, at(NOW))
}

fn settle(queue: &OutboundQueue, n: u8, what: Settle) -> Result<bool, StoreError> {
    queue.settle(ALICE, [n; 16], at(NOW), |_| Some(what))
}

const SENDING: Begin = Begin::Sending { edge_store: 7 };

/// Makes the submission `[n; 16]` of 4 bytes and brings it to a state, all at [`NOW`].
fn reach(store: &AccountStore, queue: &OutboundQueue, n: u8, state: &str) {
    let hold = (state == "held").then_some(NOW + 100);
    create(store, ALICE, n, b"body", hold);
    let settled = match state {
        "held" | "queued" => return,
        "canceled" => return assert_eq!(cancel(store, n), Ok(())),
        "failed" => return assert_eq!(begin(queue, n, Begin::KeyExpired), Ok(true)),
        "sending" => None,
        "relayed" => Some(Settle::Relayed),
        "delivered" => Some(Settle::Delivered),
        "unknown" => Some(Settle::Unknown),
        other => panic!("no state {other}"),
    };
    assert_eq!(begin(queue, n, SENDING), Ok(true));
    if let Some(what) = settled {
        assert_eq!(settle(queue, n, what), Ok(true));
    }
}

/// State, failure, edge store, `updated` after [`NOW`], size and blob of the row `[n; 16]`.
fn row(data: &Data, n: u8) -> String {
    let id = format!("{n:02x}").repeat(16);
    let sql = format!(
        "SELECT concat_ws('|', state, ifnull(failure,'-'), ifnull(edge_store,'-'), updated-{NOW}, size_bytes,
         iif(blob_id IS NULL,'-','blob')) FROM submission WHERE id=x'{id}'"
    );
    text(&data.connection(), &sql)
}

fn used(data: &Data) -> i64 {
    let sql = "SELECT used_bytes FROM quota";
    data.connection()
        .query_row(sql, [], |row| row.get(0))
        .unwrap()
}

fn bytes(read: Result<Box<dyn Read + Send>, StoreError>) -> Result<Vec<u8>, StoreError> {
    let mut bytes = Vec::new();
    read?.read_to_end(&mut bytes).unwrap();
    Ok(bytes)
}

fn blob_path(data: &Data, n: u8) -> PathBuf {
    AccountPaths::new(&data.0, ALICE).blob(BlobId([n; 16])).file
}

#[test]
fn inv_11_the_account_of_a_row_is_never_another_s() {
    on_both(|data, source| {
        let (store, queue) = open_queue(data.on(source));
        fs::create_dir_all(database_path(&data.0, BOB).parent().unwrap()).unwrap();
        assert_eq!(store.create(BOB, 1_000), Created::Made);
        // The same ids, with other bytes, sizes and keys.
        create(&store, ALICE, 1, b"of alice 01", None);
        create(&store, BOB, 1, b"bob", None);
        let bobs = queue.begin(BOB, [1; 16], Begin::Sending { edge_store: 3 }, at(NOW));
        assert_eq!(bobs, Ok(true));
        let before = super::sweep::everything(data, BOB);

        let due = queue.due(ALICE).ok().unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!((due[0].size, due[0].edge_store), (11, None));
        // Bob's is `sending` and Alice's is not yet.
        assert_eq!(
            bytes(queue.read(ALICE, [1; 16])),
            Err(StoreError::NoSuchBlob)
        );
        assert_eq!(begin(&queue, 1, SENDING), Ok(true));
        assert_eq!(bytes(queue.read(ALICE, [1; 16])).unwrap(), b"of alice 01");
        let seen = queue.settle(ALICE, [1; 16], at(NOW), |found| {
            let found = found.unwrap();
            assert_eq!((found.size, found.edge_store), (11, Some(7)));
            Some(Settle::Delivered)
        });
        assert_eq!(seen, Ok(true));
        assert_eq!(used(data), 0);
        assert!(
            before == super::sweep::everything(data, BOB),
            "another account changed"
        );
    });
}

/// Every table of the account but `submission` and `quota`, row for row.
fn other_tables(data: &Data) -> Vec<(String, Vec<Vec<Value>>)> {
    let conn = data.connection();
    let rows = |sql: &str| -> Vec<Vec<Value>> {
        let mut statement = conn.prepare(sql).unwrap();
        let columns = statement.column_count();
        statement
            .query_map([], |row| (0..columns).map(|n| row.get(n)).collect())
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    let names =
        "SELECT name FROM sqlite_schema WHERE type='table' AND name NOT IN('submission','quota')
                 ORDER BY name";
    let tables = rows(names).into_iter().map(|row| match &row[0] {
        Value::Text(name) => (name.clone(), rows(&format!("SELECT * FROM \"{name}\""))),
        other => panic!("{other:?}"),
    });
    tables.collect()
}

/// Every file below `blobs/`, with its bytes.
fn blob_files(data: &Data) -> Vec<(PathBuf, Vec<u8>)> {
    let blobs = AccountPaths::new(&data.0, ALICE).blobs;
    let mut files = super::sweep::everything(data, ALICE);
    files.retain(|(path, _)| path.starts_with(&blobs));
    files
}

#[test]
fn inv_11_no_call_touches_stored_mail() {
    on_both(|data, source| {
        let (store, queue) = open_queue(data.on(source));
        assert_eq!(
            send(&store, 1, b"body"),
            Inserted::Committed(PushHandles::default())
        );
        store.enrol(ALICE, &super::keys::FIRST, at(NOW)).unwrap();
        let mut budget = Budget::new(9);
        let upload = BlobId([0x20; 16]);
        store
            .add_upload(ALICE, upload, &mut &b"upload"[..], &mut budget, i64::MAX)
            .unwrap();
        // Each of its own size, so that the sum tells which blobs were given up.
        create(&store, ALICE, 1, b"a", Some(NOW + 1));
        for n in 2..=7_u8 {
            create(&store, ALICE, n, &vec![n; usize::from(n)], None);
        }
        let limit = || text(&data.connection(), "SELECT limit_bytes FROM quota");
        let before = (other_tables(data), blob_files(data), limit());
        let was_used = used(data);

        assert_eq!(queue.due(ALICE).ok().unwrap().len(), 7);
        let later = queue.begin(ALICE, [1; 16], Begin::Queued, at(NOW + 1));
        assert_eq!(later, Ok(true));
        assert_eq!(begin(&queue, 2, Begin::KeyExpired), Ok(true));
        for n in [1, 3, 4, 5, 6] {
            assert_eq!(begin(&queue, n, SENDING), Ok(true));
            assert!(queue.read(ALICE, [n; 16]).is_ok());
        }
        for (n, what) in [
            (1, Settle::Relayed),
            (1, Settle::Delivered),
            (3, Settle::Undelivered),
            (4, Settle::KeyExpired),
            (5, Settle::Refused),
            (6, Settle::Unknown),
        ] {
            assert_eq!(settle(&queue, n, what), Ok(true));
        }

        assert!(before.0 == other_tables(data), "another table changed");
        assert!(before.1 == blob_files(data), "a file changed or is gone");
        assert_eq!(before.2, limit());
        assert_eq!(was_used - used(data), 1 + 2 + 3 + 4 + 5 + 6);
    });
}

#[test]
fn due_gives_what_waits_and_nothing_else() {
    on_both(|data, source| {
        let (store, queue) = open_queue(data.on(source));
        assert_eq!(queue.due(ALICE).ok().unwrap().len(), 0);
        // By id, not by the order of their making.
        for (n, state) in [
            (8, "relayed"),
            (7, "unknown"),
            (6, "canceled"),
            (5, "failed"),
            (4, "delivered"),
            (3, "sending"),
            (2, "queued"),
            (1, "held"),
        ] {
            reach(&store, &queue, n, state);
        }
        let due = queue.due(ALICE).ok().unwrap();
        let ids: Vec<_> = due.iter().map(|row| row.id).collect();
        assert_eq!(ids, [[1; 16], [2; 16], [3; 16], [8; 16]]);
        let fields = |row: &OutboundRow| {
            (
                row.size,
                row.key_id,
                row.hold_until,
                row.edge_store,
                row.created,
            )
        };
        assert_eq!(fields(&due[0]), (4, [1; 32], Some(NOW + 100), None, NOW));
        assert_eq!(fields(&due[1]), (4, [2; 32], None, None, NOW));
        assert_eq!(fields(&due[2]), (4, [3; 32], None, Some(7), NOW));
        assert_eq!(fields(&due[3]), (0, [8; 32], None, Some(7), NOW));
        assert!(due[0].state == OutboundState::Held);
        assert!(due[1].state == OutboundState::Queued);
        assert!(due[2].state == OutboundState::Sending);
        assert!(due[3].state == OutboundState::Sending);
    });
}

#[test]
fn read_opens_only_what_is_sending() {
    on_both(|data, source| {
        let (store, queue) = open_queue(data.hasty(source));
        let states = [
            "held",
            "queued",
            "delivered",
            "failed",
            "canceled",
            "unknown",
            "relayed",
            "sending",
        ];
        for (n, state) in (1..).zip(states) {
            reach(&store, &queue, n, state);
        }
        for n in (1..=7).chain([9]) {
            let refused = bytes(queue.read(ALICE, [n; 16]));
            assert_eq!(refused, Err(StoreError::NoSuchBlob), "{n}");
        }
        // No connection is held while the bytes are read: the account takes a delivery and another call.
        let mut reader = queue.read(ALICE, [8; 16]).ok().unwrap();
        assert_eq!(
            send(&store, 1, b"mail"),
            Inserted::Committed(PushHandles::default())
        );
        assert_eq!(queue.due(ALICE).ok().unwrap().len(), 4);
        let mut body = Vec::new();
        reader.read_to_end(&mut body).unwrap();
        assert_eq!(body, b"body");

        let file = blob_path(data, 8);
        for wrong in [&b"body+"[..], b"bod"] {
            fs::write(&file, wrong).unwrap();
            let refused = bytes(queue.read(ALICE, [8; 16]));
            assert_eq!(refused, Err(StoreError::Disk(ErrorKind::InvalidData)));
        }
        fs::remove_file(&file).unwrap();
        let lost = bytes(queue.read(ALICE, [8; 16]));
        assert_eq!(lost, Err(StoreError::Disk(ErrorKind::NotFound)));
    });
}

/// What is asked of a row.
enum Ask {
    Begin(Begin),
    Settle(Settle),
}

fn asks() -> [(&'static str, Ask); 9] {
    [
        ("Queued", Ask::Begin(Begin::Queued)),
        ("Sending", Ask::Begin(Begin::Sending { edge_store: 9 })),
        ("begin KeyExpired", Ask::Begin(Begin::KeyExpired)),
        ("Relayed", Ask::Settle(Settle::Relayed)),
        ("Delivered", Ask::Settle(Settle::Delivered)),
        ("Undelivered", Ask::Settle(Settle::Undelivered)),
        ("KeyExpired", Ask::Settle(Settle::KeyExpired)),
        ("Refused", Ask::Settle(Settle::Refused)),
        ("Unknown", Ask::Settle(Settle::Unknown)),
    ]
}

/// The two tables of the card: what each pair of a row and a value makes of the row, 50 seconds later. `None`: the
/// call says `false` and writes nothing.
fn after(row: &str, ask: &str) -> Option<&'static str> {
    match (row, ask) {
        ("due" | "no hold", "Queued") => Some("queued|-|-|50|4|blob"),
        ("due" | "no hold" | "queued", "Sending") => Some("sending|-|9|50|4|blob"),
        ("due" | "no hold" | "queued", "begin KeyExpired") => Some("failed|keyExpired|-|50|0|-"),
        ("sending", "Relayed") => Some("sending|-|7|0|0|-"),
        ("sending" | "relayed" | "unknown", "Delivered") => Some("delivered|-|7|50|0|-"),
        ("sending" | "relayed" | "unknown", "Undelivered") => Some("failed|undelivered|7|50|0|-"),
        ("sending", "KeyExpired") => Some("failed|keyExpired|7|50|0|-"),
        ("sending", "Refused") => Some("failed|refused|7|50|0|-"),
        ("sending" | "relayed", "Unknown") => Some("unknown|-|7|50|0|-"),
        _ => None,
    }
}

#[test]
fn the_two_tables_of_what_may_be_written() {
    on_both(|_, source| {
        for (name, state, before) in [
            ("early", "held", "held|-|-|0|4|blob"),
            ("due", "held", "held|-|-|0|4|blob"),
            ("no hold", "held", "held|-|-|0|4|blob"),
            ("queued", "queued", "queued|-|-|0|4|blob"),
            ("sending", "sending", "sending|-|7|0|4|blob"),
            ("relayed", "relayed", "sending|-|7|0|0|-"),
            ("delivered", "delivered", "delivered|-|7|0|0|-"),
            ("failed", "failed", "failed|keyExpired|-|0|0|-"),
            ("canceled", "canceled", "canceled|-|-|0|0|-"),
            ("unknown", "unknown", "unknown|-|7|0|0|-"),
        ] {
            for (ask_name, ask) in asks() {
                let data = account(1_000);
                let (store, queue) = open_queue(data.on(source));
                reach(&store, &queue, 1, state);
                // Its time: the second of the call, or one later than it. No call makes a `held` row without one.
                match name {
                    "due" => data.sql(&format!("UPDATE submission SET hold_until={}", NOW + 50)),
                    "early" => data.sql(&format!("UPDATE submission SET hold_until={}", NOW + 51)),
                    "no hold" => data.sql("UPDATE submission SET hold_until=NULL"),
                    _ => {}
                }
                let context = format!("{name}, {ask_name}");
                assert_eq!(row(&data, 1), before, "{context}");
                let now = at(NOW + 50);
                let written = match ask {
                    Ask::Begin(step) => queue.begin(ALICE, [1; 16], step, now),
                    Ask::Settle(what) => queue.settle(ALICE, [1; 16], now, |_| Some(what)),
                };
                let expected = after(name, ask_name);
                assert_eq!(written, Ok(expected.is_some()), "{context}");
                assert_eq!(row(&data, 1), expected.unwrap_or(before), "{context}");
                // The charge is what the row still holds.
                let held = if row(&data, 1).ends_with("|4|blob") {
                    4
                } else {
                    0
                };
                assert_eq!(used(&data), held, "{context}");
            }
        }
        // No such row, and a `decide` that says nothing.
        let data = account(1_000);
        let (store, queue) = open_queue(data.on(source));
        reach(&store, &queue, 1, "sending");
        assert_eq!(begin(&queue, 2, SENDING), Ok(false));
        let none = queue.settle(ALICE, [2; 16], at(NOW), |found| {
            assert!(found.is_none());
            Some(Settle::Delivered)
        });
        assert_eq!(none, Ok(false));
        let nothing = queue.settle(ALICE, [1; 16], at(NOW), |found| {
            assert!(found.is_some());
            None
        });
        assert_eq!(nothing, Ok(false));
        assert_eq!(row(&data, 1), "sending|-|7|0|4|blob");
        assert_eq!(used(&data), 4);
    });
}

/// SCR-005, test 8. Two stores, as two connections that only `SQLite` keeps apart.
#[test]
fn inv_11_a_cancel_and_a_begin_exclude_each_other() {
    on_both(|data, source| {
        let (store, queue) = open_queue(data.on(source));
        let other = data.on(source);
        drop(other.writer(ALICE).unwrap());
        for n in 1..=60 {
            create(&store, ALICE, n, b"body", None);
            let start = std::sync::Barrier::new(2);
            let (began, canceled) = thread::scope(|scope| {
                let began = scope.spawn(|| {
                    start.wait();
                    begin(&queue, n, SENDING)
                });
                start.wait();
                let canceled = cancel(&other, n);
                (began.join().unwrap(), canceled)
            });
            let began = began.unwrap();
            let expected = if began {
                Err(SubmissionRefused::CannotUnsend)
            } else {
                Ok(())
            };
            assert_eq!(canceled, expected, "round {n}");
        }
        // And so in a fixed order: from the look at the row to the end, nobody else can write.
        let mut store = data.on(source);
        let path = data.0.clone();
        let found = Arc::new(Mutex::new(Vec::new()));
        let looks = Arc::clone(&found);
        create(&store, ALICE, 61, b"body", None);
        hook(&mut store, move |step, _| {
            let other = open(&path, ALICE, Access::Writer).unwrap();
            other.execute_batch("PRAGMA busy_timeout=0").unwrap();
            let locked = other.execute_batch("BEGIN IMMEDIATE; ROLLBACK").is_err();
            looks.lock().unwrap().push((step, locked));
            Ok(())
        });
        let (_store, queue) = open_queue(store);
        assert_eq!(begin(&queue, 61, SENDING), Ok(true));
        assert_eq!(settle(&queue, 61, Settle::Delivered), Ok(true));
        assert_eq!(settle(&queue, 61, Settle::Delivered), Ok(false));
        let found = found.lock().unwrap();
        let mut inside = false;
        for (step, locked) in found.iter() {
            inside |= *step == Step::Begun;
            inside &= *step != Step::Committed;
            assert_eq!(*locked, inside, "{step:?}");
            inside &= *step != Step::RollBack;
        }
        assert_eq!(found.iter().filter(|one| one.0 == Step::Begun).count(), 3);
    });
}

/// SCR-005, test 10.
#[test]
fn accepted_gives_the_charge_back_once() {
    on_both(|data, source| {
        let (store, queue) = open_queue(data.on(source));
        reach(&store, &queue, 1, "sending");
        create(&store, ALICE, 2, b"stays", None);
        assert_eq!(used(data), 9);
        assert_eq!(settle(&queue, 1, Settle::Relayed), Ok(true));
        assert_eq!(used(data), 5);
        let after = row(data, 1);
        assert_eq!(settle(&queue, 1, Settle::Relayed), Ok(false));
        assert_eq!((row(data, 1), used(data)), (after, 5));
        data.check(false);
    });
}

/// SCR-005, test 12, as SCR-096 amends it.
#[test]
fn an_unknown_row_gives_its_charge_once_and_can_still_be_delivered() {
    on_both(|data, source| {
        let (store, queue) = open_queue(data.on(source));
        reach(&store, &queue, 1, "sending");
        create(&store, ALICE, 2, b"stays", None);
        assert_eq!(settle(&queue, 1, Settle::Unknown), Ok(true));
        assert_eq!(used(data), 5);
        assert_eq!(queue.due(ALICE).ok().unwrap().len(), 1);
        assert_eq!(
            bytes(queue.read(ALICE, [1; 16])),
            Err(StoreError::NoSuchBlob)
        );
        assert_eq!(cancel(&store, 1), Err(SubmissionRefused::CannotUnsend));
        for what in [Settle::KeyExpired, Settle::Refused, Settle::Unknown] {
            assert_eq!(settle(&queue, 1, what), Ok(false));
        }
        assert_eq!(settle(&queue, 1, Settle::Delivered), Ok(true));
        assert_eq!(row(data, 1), "delivered|-|7|0|0|-");
        assert_eq!(used(data), 5);
        data.check(false);
    });
}

/// Four rows: `[1; 16]` is held until a second after [`NOW`], the others are queued.
fn four(data: &Data, source: usize) {
    let store = data.on(source);
    create(&store, ALICE, 1, b"one", Some(NOW + 1));
    for n in 2..=4 {
        create(&store, ALICE, n, &vec![n; usize::from(n) + 3], None);
    }
}

/// Every value of `Begin` and `Settle` that writes, once each but `Delivered`.
fn every_write(queue: &OutboundQueue) -> Result<(), StoreError> {
    assert!(queue.begin(ALICE, [1; 16], Begin::Queued, at(NOW + 1))?);
    assert!(begin(queue, 1, SENDING)?);
    assert!(settle(queue, 1, Settle::Relayed)?);
    assert!(settle(queue, 1, Settle::Delivered)?);
    assert!(begin(queue, 2, Begin::KeyExpired)?);
    assert!(begin(queue, 3, SENDING)?);
    assert!(settle(queue, 3, Settle::Unknown)?);
    assert!(begin(queue, 4, SENDING)?);
    assert!(settle(queue, 4, Settle::Refused)?);
    Ok(())
}

/// The charge is right before anything is repaired. A file that a row gave up is still there, and the sweep
/// takes it once it is an hour old, and not before.
fn check_what_is_left(data: &Data, source: usize, context: &str) {
    data.check(false);
    let named = "SELECT count(blob_id) FROM submission";
    let named: usize = text(&data.connection(), named).parse().unwrap();
    let files = data.files().0.len();
    let store = data.on(source);
    assert_eq!(store.sweep(ALICE, SystemTime::now()), done(0), "{context}");
    let gone = u64::try_from(files - named).unwrap();
    assert_eq!(sweep(&store), done(gone), "{context}");
    data.check(true);
}

#[test]
fn a_failure_at_every_step_of_a_call_changes_nothing_or_all() {
    on_both(|_, source| {
        let data = account(1_000);
        four(&data, source);
        let mut store = data.on(source);
        let seen = hook(&mut store, |_, _| Ok(()));
        every_write(&open_queue(store).1).unwrap();
        let steps = take(&seen).len();
        assert!(steps > 50);
        for fail in 0..steps {
            let data = account(1_000);
            four(&data, source);
            let mut store = data.on(source);
            let passed = AtomicUsize::new(0);
            let seen = hook(&mut store, move |_, _| {
                match passed.fetch_add(1, Ordering::Relaxed) {
                    n if n == fail => Err(BROKEN),
                    _ => Ok(()),
                }
            });
            let (store, queue) = open_queue(store);
            let why = every_write(&queue).err().unwrap();
            let last = take(&seen);
            let context = format!("step {fail}, {last:?}");
            let sent = matches!(last.last(), Some(Step::Commit | Step::Committed));
            let expected = if sent {
                StoreError::CommitFailed
            } else {
                BROKEN
            };
            assert_eq!(why, expected, "{context}");
            drop((store, queue));
            check_what_is_left(&data, source, &context);
        }
    });
}

/// Stops a process at every step. This shows nothing about a power cut.
#[test]
fn a_crash_at_every_step_of_a_call_leaves_the_charge_right() {
    if let Some(([source, last], data)) = given() {
        let mut store = data.on(source);
        let passed = AtomicUsize::new(0);
        hook(&mut store, move |_, _| {
            if passed.fetch_add(1, Ordering::Relaxed) == last {
                std::process::abort();
            }
            Ok(())
        });
        every_write(&open_queue(store).1).unwrap();
        return;
    }
    let test = "outbound::a_crash_at_every_step_of_a_call_leaves_the_charge_right";
    on_both(|_, source| {
        for step in 0.. {
            let data = account(1_000);
            four(&data, source);
            let ended = child(test, &format!("{source}:{step}:{}", data.0.display()));
            check_what_is_left(&data, source, &format!("step {step}"));
            if ended.status.success() {
                assert!(step > 50);
                assert!(String::from_utf8_lossy(&ended.stdout).contains("1 passed"));
                assert_eq!(row(&data, 4), "failed|refused|7|0|0|-");
                break;
            }
            assert_eq!(ended.status.signal(), Some(SIGABRT), "{ended:?}");
        }
    });
}

/// Card test 7: the connection is back before the file is opened.
#[test]
fn read_gives_the_lease_back_before_the_file_is_opened() {
    use super::super::super::sources::{KeepsOpen, OneAtATime};
    use super::blob::{Leased, Looks};
    on_both(|data, source| {
        let (plain, queue) = open_queue(data.on(source));
        reach(&plain, &queue, 1, "sending");
        drop((plain, queue));
        let out = Arc::<AtomicUsize>::default();
        let seen = Arc::<Mutex<Vec<usize>>>::default();
        let path = data.0.clone();
        let mut store = match source {
            0 => data.store(Leased(OneAtATime { data: path }, Arc::clone(&out))),
            _ => data.store(Leased(KeepsOpen::new(path), Arc::clone(&out))),
        };
        let seen_by_disk = Arc::clone(&seen);
        store.blobs = FsBlobStore::on(
            data.0.clone(),
            Looks {
                out,
                seen: seen_by_disk,
            },
        );
        let (_store, queue) = open_queue(store);
        assert_eq!(bytes(queue.read(ALICE, [1; 16])).unwrap(), b"body");
        assert_eq!(*seen.lock().unwrap(), [0]);
    });
}

/// The sender answers a final row and "no such row" differently.
#[test]
fn decide_sees_the_state_of_a_row_in_each_of_the_seven() {
    on_both(|data, source| {
        let (store, queue) = open_queue(data.on(source));
        let states = [
            "held",
            "queued",
            "sending",
            "delivered",
            "failed",
            "canceled",
            "unknown",
        ];
        for (n, state) in (1..).zip(states) {
            reach(&store, &queue, n, state);
            let mut seen = None;
            let written = queue.settle(ALICE, [n; 16], at(NOW), |row| {
                seen = row.map(|row| match row.state {
                    OutboundState::Held => "held",
                    OutboundState::Queued => "queued",
                    OutboundState::Sending => "sending",
                    OutboundState::Delivered => "delivered",
                    OutboundState::Failed => "failed",
                    OutboundState::Canceled => "canceled",
                    OutboundState::Unknown => "unknown",
                });
                None
            });
            assert_eq!(written, Ok(false), "{state}");
            assert_eq!(seen, Some(state));
        }
    });
}
