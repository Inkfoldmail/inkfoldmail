use std::cell::Cell;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use super::*;
use crate::pool::ready_after;
use crate::{AccountDbPool, Error};

const NOW: Duration = Duration::ZERO;
/// Longer than any test waits, `SQLite`'s own 5 seconds included. A test that waits this long has failed.
const LONG: Duration = Duration::from_secs(15);
const TEN_MINUTES: u64 = 600_000;

type Pool = AccountDbPool<usize>;

/// A pool on a directory of databases named by number, with a clock in milliseconds that only the test moves.
struct Fixture {
    pool: Pool,
    clock: Arc<AtomicU64>,
    dir: Dir,
}

impl Fixture {
    fn new(databases: usize) -> Self {
        let dir = Dir::new();
        for key in 0..databases {
            dir.database(&key.to_string());
        }
        let clock = Arc::new(AtomicU64::new(0));
        let (home, time) = (dir.0.clone(), Arc::clone(&clock));
        let pool = AccountDbPool::new(
            8192,
            move |key: &usize| home.join(key.to_string()),
            move || Duration::from_millis(time.load(Ordering::SeqCst)),
        );
        Self {
            pool: pool.unwrap(),
            clock,
            dir,
        }
    }

    fn pass(&self, milliseconds: u64) {
        self.clock.fetch_add(milliseconds, Ordering::SeqCst);
    }

    /// The WAL of an open account is there; closing the account removes it.
    fn is_open(&self, key: usize) -> bool {
        self.dir.file(&format!("{key}-wal")).exists()
    }

    fn wait_until_moving(&self, key: usize) {
        let start = Instant::now();
        while !self.pool.is_moving(&key) {
            assert!(start.elapsed() < LONG, "the account never moved");
            thread::yield_now();
        }
    }

    /// Opens an account, writes a row and gives the connection back.
    fn write(&self, key: usize) {
        let writer = self.pool.writer(&key, NOW).unwrap();
        writer.execute_batch("INSERT INTO t VALUES(1)").unwrap();
    }
}

#[test]
fn a_file_limit_below_8192_is_refused() {
    let pool = |limit| AccountDbPool::new(limit, |_: &u8| PathBuf::new(), Duration::default);
    assert_eq!(pool(8191).err(), Some(Error::FileLimit));
    assert!(pool(8192).is_ok());
}

#[test]
fn every_connection_has_the_five_settings_also_after_an_idle_close() {
    let f = Fixture::new(1);
    for _ in 0..2 {
        let leases = [
            f.pool.reader(&0, NOW).unwrap(),
            f.pool.reader(&0, NOW).unwrap(),
            f.pool.writer(&0, NOW).unwrap(),
        ];
        for lease in &leases {
            super::open::assert_five(lease);
        }
        drop(leases);
        f.pass(TEN_MINUTES);
        assert_eq!(f.pool.close_idle().accounts, 1);
        assert!(!f.is_open(0));
    }
}

#[test]
fn a_reader_sees_what_the_writer_wrote_and_cannot_write() {
    let f = Fixture::new(1);
    f.write(0);
    let reader = f.pool.reader(&0, NOW).unwrap();
    assert_eq!(count(&reader, "t"), 1);
    let refused = reader.execute_batch("INSERT INTO t VALUES(2)").unwrap_err();
    // 8 is SQLITE_READONLY.
    assert_eq!(Error::from(refused), Error::Sqlite { code: 8 });
}

#[test]
fn a_second_writer_and_a_third_reader_are_busy_until_one_is_given_back() {
    let f = Fixture::new(1);
    let writer = f.pool.writer(&0, NOW).unwrap();
    let readers = [
        f.pool.reader(&0, NOW).unwrap(),
        f.pool.reader(&0, NOW).unwrap(),
    ];
    assert_eq!(f.pool.writer(&0, NOW).unwrap_err(), Error::Busy);
    assert_eq!(f.pool.reader(&0, NOW).unwrap_err(), Error::Busy);
    let short = Duration::from_millis(5);
    assert_eq!(f.pool.reader(&0, short).unwrap_err(), Error::Busy);

    thread::scope(|scope| {
        let waiting = [
            scope.spawn(|| f.pool.writer(&0, LONG).map(drop)),
            scope.spawn(|| f.pool.reader(&0, LONG).map(drop)),
        ];
        drop(writer);
        drop(readers);
        for thread in waiting {
            assert_eq!(thread.join().unwrap(), Ok(()));
        }
    });
    // The connections were used again, not opened a second time.
    let _writer = f.pool.writer(&0, NOW).unwrap();
    let _readers = [
        f.pool.reader(&0, NOW).unwrap(),
        f.pool.reader(&0, NOW).unwrap(),
    ];
    assert_eq!(f.pool.reader(&0, NOW).unwrap_err(), Error::Busy);
}

#[test]
fn a_transaction_left_open_is_rolled_back() {
    let f = Fixture::new(1);
    for _ in 0..2 {
        let writer = f.pool.writer(&0, NOW).unwrap();
        assert!(writer.is_autocommit());
        assert_eq!(count(&writer, "t"), 0);
        writer
            .execute_batch("BEGIN IMMEDIATE; INSERT INTO t VALUES(1)")
            .unwrap();
    }
    let reader = f.pool.reader(&0, NOW).unwrap();
    assert_eq!(count(&reader, "t"), 0);
}

#[test]
fn a_connection_with_a_changed_setting_is_not_used_again() {
    let f = Fixture::new(1);
    let writer = f.pool.writer(&0, NOW).unwrap();
    writer.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
    drop(writer);
    super::open::assert_five(&f.pool.writer(&0, NOW).unwrap());

    // The same for an account that then goes without a writer: it closes, and the result counts it.
    let writer = f.pool.writer(&0, NOW).unwrap();
    writer.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
    drop(writer);
    f.pass(TEN_MINUTES);
    let closed = f.pool.close_idle();
    assert_eq!((closed.accounts, closed.not_checkpointed), (1, 1));
}

#[test]
fn an_account_closes_after_ten_minutes_without_a_lease() {
    let f = Fixture::new(3);
    f.write(0);
    let held = f.pool.reader(&1, NOW).unwrap();
    f.pass(1);
    f.write(2);

    f.pass(TEN_MINUTES - 2);
    assert_eq!(f.pool.close_idle().accounts, 0);
    f.pass(1);
    let closed = f.pool.close_idle();
    assert_eq!((closed.accounts, closed.not_checkpointed), (1, 0));
    assert_eq!([0, 1, 2].map(|key| f.is_open(key)), [false, true, true]);
    f.pass(1);
    assert_eq!(f.pool.close_idle().accounts, 1);
    assert_eq!([0, 1, 2].map(|key| f.is_open(key)), [false, true, false]);

    // The time counts from the end of the lease, not from its start.
    drop(held);
    f.pass(TEN_MINUTES - 1);
    assert_eq!(f.pool.close_idle().accounts, 0);
    f.pass(1);
    assert_eq!(f.pool.close_idle().accounts, 1);
    assert_eq!(f.dir.names(), ["0", "1", "2"]);

    let reader = f.pool.reader(&0, NOW).unwrap();
    assert_eq!(count(&reader, "t"), 1);
}

#[test]
fn the_129th_account_closes_the_least_recently_used_one_without_a_lease() {
    let f = Fixture::new(131);
    let oldest = f.pool.reader(&0, NOW).unwrap();
    for key in 1..128 {
        f.pass(1);
        f.write(key);
    }
    f.pass(1);
    f.write(1);
    // 0 has a lease and 1 was used again, so 2 goes.
    f.pass(1);
    f.write(128);
    let closed: Vec<_> = (0..129).filter(|key| !f.is_open(*key)).collect();
    assert_eq!(closed, [2]);
    drop(oldest);
    f.pass(1);
    f.write(129);
    let closed: Vec<_> = (0..130).filter(|key| !f.is_open(*key)).collect();
    assert_eq!(closed, [2, 3]);
    assert_eq!(f.pool.close_idle().not_checkpointed, 0);
}

#[test]
fn an_account_that_fails_to_open_uses_up_no_place() {
    let f = Fixture::new(128);
    for key in 1000..1200 {
        assert_eq!(f.pool.writer(&key, NOW).unwrap_err(), Error::NoDatabase);
        assert_eq!(f.pool.reader(&key, NOW).unwrap_err(), Error::NoDatabase);
    }
    let leases: Vec<_> = (0..128)
        .map(|key| f.pool.writer(&key, NOW).unwrap())
        .collect();
    assert_eq!(f.pool.writer(&1000, NOW).unwrap_err(), Error::Busy);
    drop(leases);
    // It comes in once the file is there.
    f.dir.database("1000");
    f.write(1000);
}

#[test]
fn a_reader_that_fails_to_open_uses_up_no_place() {
    let f = Fixture::new(1);
    let _writer = f.pool.writer(&0, NOW).unwrap();
    let (path, aside) = (f.dir.file("0"), f.dir.file("aside"));
    fs::rename(&path, &aside).unwrap();
    for _ in 0..3 {
        assert_eq!(f.pool.reader(&0, NOW).unwrap_err(), Error::NoDatabase);
    }
    fs::rename(&aside, &path).unwrap();
    let _readers = [
        f.pool.reader(&0, NOW).unwrap(),
        f.pool.reader(&0, NOW).unwrap(),
    ];
}

/// Holds the database so that opening it blocks inside `SQLite`, up to its limit of 5 seconds.
fn block(path: &std::path::Path) -> Connection {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(
        "PRAGMA locking_mode=EXCLUSIVE; BEGIN IMMEDIATE; INSERT INTO t VALUES(9); COMMIT",
    )
    .unwrap();
    conn
}

#[test]
fn an_account_that_is_slow_to_open_blocks_no_other_and_opens_once() {
    let f = Fixture::new(2);
    let blocker = block(&f.dir.file("0"));
    thread::scope(|scope| {
        let slow = [(); 2].map(|()| scope.spawn(|| f.pool.reader(&0, LONG)));
        // Until one of the two is inside the opening.
        f.wait_until_moving(0);
        assert_eq!(f.pool.writer(&0, NOW).unwrap_err(), Error::Busy);
        f.write(1);
        assert!(f.pool.is_moving(&0), "it was not slow");
        drop(blocker);
        let leases = slow.map(|thread| thread.join().unwrap().unwrap());
        // Both have the same account: its readers are used up, and its one writer is free.
        assert_eq!(f.pool.reader(&0, NOW).unwrap_err(), Error::Busy);
        f.write(0);
        drop(leases);
    });
}

/// A reader outside the pool keeps the checkpoint from finishing. `SQLite` waits 5 seconds for it.
#[test]
fn a_checkpoint_that_is_blocked_is_counted_blocks_no_other_account_and_loses_nothing() {
    let f = Fixture::new(2);
    let outside = open_database(&f.dir.file("0")).unwrap();
    outside.execute_batch("BEGIN").unwrap();
    assert_eq!(count(&outside, "t"), 0);
    f.write(0);
    f.pass(TEN_MINUTES);
    thread::scope(|scope| {
        let (done, closed) = mpsc::channel();
        let pool = &f.pool;
        scope.spawn(move || done.send(pool.close_idle()).unwrap());
        f.wait_until_moving(0);
        assert_eq!(f.pool.writer(&0, NOW).unwrap_err(), Error::Busy);
        f.write(1);
        assert!(
            closed.try_recv().is_err(),
            "the checkpoint was over already"
        );
        let closed = closed.recv().unwrap();
        assert_eq!(closed.not_checkpointed, 1);
    });
    drop(outside);
    let reader = f.pool.reader(&0, LONG).unwrap();
    assert_eq!(count(&reader, "t"), 1);
}

#[test]
fn many_threads_on_more_accounts_than_places_lose_no_row_and_never_share_a_writer() {
    const KEYS: usize = 140;
    const THREADS: u32 = 16;
    let f = Fixture::new(KEYS);
    let writing: Vec<_> = (0..KEYS).map(|_| AtomicBool::new(false)).collect();
    thread::scope(|scope| {
        for number in 0..THREADS {
            let (f, writing) = (&f, &writing);
            scope.spawn(move || {
                for i in 0..KEYS {
                    // Every thread in an order of its own; 3 and 140 have no common factor.
                    let key = (i * 3 + number as usize * 9) % KEYS;
                    let writer = f.pool.writer(&key, LONG).unwrap();
                    assert!(!writing[key].swap(true, Ordering::SeqCst));
                    writer
                        .execute("INSERT INTO t VALUES(?1)", [number])
                        .unwrap();
                    writing[key].store(false, Ordering::SeqCst);
                    drop(writer);
                    let reader = f.pool.reader(&key, LONG).unwrap();
                    assert!(count(&reader, "t") >= 1);
                    f.pass(1);
                }
            });
        }
    });
    for key in 0..KEYS {
        let reader = f.pool.reader(&key, NOW).unwrap();
        let rows: i64 = reader
            .query_row("SELECT count(DISTINCT x) FROM t", [], |row| row.get(0))
            .unwrap();
        assert_eq!((rows, count(&reader, "t")), (16, 16), "account {key}");
    }
}

#[test]
fn what_a_lease_did_to_its_connection_does_not_reach_the_next() {
    let f = Fixture::new(2);
    let other = f.dir.file("1");
    let attach = format!("ATTACH '{}' AS other", other.to_str().unwrap());
    let state = |conn: &Connection| -> (usize, i64, String) {
        let databases = conn
            .prepare("PRAGMA database_list")
            .unwrap()
            .query_map([], |_| Ok(()))
            .unwrap()
            .count();
        let read = |name| conn.query_row(name, [], |row| row.get(0)).unwrap();
        let locking = "PRAGMA main.locking_mode";
        let locking = conn.query_row(locking, [], |row| row.get(0)).unwrap();
        (databases, read("PRAGMA query_only"), locking)
    };
    for sql in [
        &attach,
        "PRAGMA query_only=ON",
        "PRAGMA locking_mode=EXCLUSIVE; INSERT INTO t VALUES(1)",
        "PRAGMA main.locking_mode=EXCLUSIVE; INSERT INTO t VALUES(1)",
        // The attached database is in the transaction that is left open.
        &format!("{attach}; BEGIN; INSERT INTO other.t VALUES(1)"),
    ] {
        // Without an open reader, or SQLite does not give the exclusive lock.
        f.pass(TEN_MINUTES);
        f.pool.close_idle();
        f.pool.writer(&0, NOW).unwrap().execute_batch(sql).unwrap();
        let reader = f.pool.reader(&0, NOW).unwrap();
        count(&reader, "t");
        let writer = f.pool.writer(&0, NOW).unwrap();
        writer.execute_batch("INSERT INTO t VALUES(2)").unwrap();
        for lease in [&reader, &writer] {
            assert_eq!(state(lease), (1, 0, "normal".into()), "{sql}");
        }
    }
    let reader = f.pool.reader(&0, NOW).unwrap();
    reader.execute_batch(&attach).unwrap();
    drop(reader);
    assert_eq!(state(&f.pool.reader(&0, NOW).unwrap()).0, 1);
    assert_eq!(count(&open_database(&other).unwrap(), "t"), 0);
}

/// Whether the writer, or a reader, that runs `sql` in one lease is another connection in the next.
///
/// The mark is a `cache_size`: it lives with a connection, and the pool does not look at it.
fn is_closed_after(f: &Fixture, reader: bool, sql: &str) -> bool {
    let take = || {
        if reader {
            f.pool.reader(&0, NOW)
        } else {
            f.pool.writer(&0, NOW)
        }
    };
    let size = || -> i64 {
        let lease = take().unwrap();
        let read = lease.query_row("PRAGMA cache_size", [], |row| row.get(0));
        read.unwrap()
    };
    take()
        .unwrap()
        .execute_batch("PRAGMA cache_size=-77")
        .unwrap();
    assert_eq!(size(), -77, "a clean lease keeps the mark");
    take().unwrap().execute_batch(sql).unwrap();
    size() != -77
}

#[test]
fn a_clean_connection_is_used_again() {
    let f = Fixture::new(1);
    for reader in [false, true] {
        assert!(
            !is_closed_after(&f, reader, "SELECT count(*) FROM t"),
            "{reader}"
        );
    }
}

#[test]
fn a_connection_with_a_temporary_table_is_closed() {
    let f = Fixture::new(1);
    for reader in [false, true] {
        for sql in [
            "CREATE TEMP TABLE kept(x)",
            "CREATE TEMP TABLE kept(x); INSERT INTO kept VALUES(1)",
        ] {
            assert!(is_closed_after(&f, reader, sql), "{reader} {sql}");
        }
    }
}

#[test]
fn a_connection_with_another_temporary_object_is_closed() {
    let f = Fixture::new(1);
    for reader in [false, true] {
        for sql in [
            // An index can be temporary only on a temporary table.
            "CREATE TEMP TABLE kept(x); CREATE INDEX temp.kept_x ON kept(x)",
            "CREATE TEMP VIEW seen AS SELECT x FROM t",
            "CREATE TEMP TRIGGER fired AFTER INSERT ON t BEGIN SELECT 1; END",
        ] {
            assert!(is_closed_after(&f, reader, sql), "{reader} {sql}");
        }
    }
}

#[test]
fn a_connection_that_ignores_check_constraints_is_closed() {
    let f = Fixture::new(1);
    for reader in [false, true] {
        let sql = "PRAGMA ignore_check_constraints=ON";
        assert!(is_closed_after(&f, reader, sql), "{reader}");
    }
}

#[test]
fn a_temporary_table_in_a_transaction_left_open_is_rolled_back_and_the_connection_used_again() {
    let f = Fixture::new(1);
    for reader in [false, true] {
        let sql = "BEGIN; CREATE TEMP TABLE kept(x)";
        assert!(!is_closed_after(&f, reader, sql), "{reader}");
    }
}

#[test]
fn a_returned_connection_has_the_busy_timeout_of_a_fresh_one() {
    let f = Fixture::new(1);
    for reader in [false, true] {
        let take = || {
            if reader {
                f.pool.reader(&0, NOW)
            } else {
                f.pool.writer(&0, NOW)
            }
        };
        let read = |sql| -> i64 {
            let lease = take().unwrap();
            lease.query_row(sql, [], |row| row.get(0)).unwrap()
        };
        let fresh = read("PRAGMA busy_timeout");
        // The store refuses a connection at 0 or less.
        assert!(fresh > 0, "{reader}");
        for value in [0, fresh + 1] {
            // The mark of `is_closed_after`: the connection is kept, not replaced.
            let sql = format!("PRAGMA cache_size=-77; PRAGMA busy_timeout={value}");
            take().unwrap().execute_batch(&sql).unwrap();
            assert_eq!(read("PRAGMA busy_timeout"), fresh, "{reader} {value}");
            assert_eq!(read("PRAGMA cache_size"), -77, "{reader} {value}");
        }
    }
}

#[test]
fn a_writer_opened_for_a_reader_has_the_busy_timeout_of_a_fresh_one() {
    let f = Fixture::new(1);
    let read = |conn: &Connection| -> i64 {
        conn.query_row("PRAGMA busy_timeout", [], |row| row.get(0))
            .unwrap()
    };
    // The first lease of the account is a reader, so the pool opens the writer too and keeps it.
    let fresh = read(&f.pool.reader(&0, NOW).unwrap());
    let writer = f.pool.writer(&0, NOW).unwrap();
    assert_eq!(read(&writer), fresh);
    writer.execute_batch("PRAGMA busy_timeout=0").unwrap();
    drop(writer);
    assert_eq!(read(&f.pool.writer(&0, NOW).unwrap()), fresh);
}

#[test]
fn a_connection_whose_roll_back_fails_is_closed() {
    let f = Fixture::new(1);
    // The first statement names a savepoint that there is none of.
    for (roll_back, kept) in [("ROLLBACK TO none", false), ("ROLLBACK", true)] {
        let conn = open_database(&f.dir.file("0")).unwrap();
        let timeout = conn.query_row("PRAGMA busy_timeout", [], |row| row.get(0));
        conn.execute_batch("BEGIN").unwrap();
        let next = ready_after(conn, timeout.unwrap(), roll_back);
        assert_eq!(next.is_some(), kept, "{roll_back}");
    }
}

thread_local! {
    /// How many more times this thread may clone a [`Fused`]. The next one panics.
    static CLONES: Cell<u32> = const { Cell::new(u32::MAX) };
}

#[derive(PartialEq, Eq, Hash)]
struct Fused(usize);

impl Clone for Fused {
    fn clone(&self) -> Self {
        let left = CLONES.get();
        assert!(left > 0, "the clone of the test");
        CLONES.set(left - 1);
        Self(self.0)
    }
}

#[test]
fn a_panic_in_the_clone_of_a_key_leaves_no_account_marked() {
    let dir = Dir::new();
    for key in 0..=128 {
        dir.database(&key.to_string());
    }
    let clock = Arc::new(AtomicU64::new(0));
    let (home, time) = (dir.0.clone(), Arc::clone(&clock));
    let pool = AccountDbPool::new(
        8192,
        move |key: &Fused| home.join(key.0.to_string()),
        move || Duration::from_millis(time.fetch_add(1, Ordering::SeqCst)),
    )
    .unwrap();
    // Panics at the first clone, then at the second, until the call needs no more. Every account answers
    // after each panic.
    let at_every_clone = |call: &dyn Fn(), accounts: usize| {
        for clones in 0..10 {
            CLONES.set(clones);
            let done = catch_unwind(AssertUnwindSafe(call)).is_ok();
            CLONES.set(u32::MAX);
            if done {
                return clones;
            }
            for key in (0..accounts).map(Fused) {
                assert!(pool.writer(&key, NOW).is_ok(), "account {}", key.0);
            }
        }
        panic!("the account stays marked");
    };
    let lease = |key| drop(pool.writer(&Fused(key), NOW).unwrap());

    // An account that is closed, and one that is open.
    assert_eq!(at_every_clone(&|| lease(0), 0), 2);
    assert_eq!(at_every_clone(&|| lease(0), 1), 1);
    // The 129th, which takes the place of another.
    (0..128).for_each(lease);
    assert_eq!(at_every_clone(&|| lease(128), 128), 3);
    // The close of the idle ones.
    clock.fetch_add(TEN_MINUTES, Ordering::SeqCst);
    let close = || pool.close_idle();
    CLONES.set(0);
    assert!(catch_unwind(AssertUnwindSafe(close)).is_err());
    CLONES.set(u32::MAX);
    assert_eq!(pool.close_idle().accounts, 128);
}

/// The ceiling on open files holds at every moment. A reader outside the pool keeps the replaced account from
/// closing for 5 seconds, and the new one must not be open during that time.
#[test]
fn the_129th_account_opens_after_the_replaced_one_is_closed() {
    let f = Fixture::new(129);
    let outside = open_database(&f.dir.file("0")).unwrap();
    outside.execute_batch("BEGIN").unwrap();
    count(&outside, "t");
    for key in 0..128 {
        f.write(key);
        f.pass(1);
    }
    thread::scope(|scope| {
        let new = scope.spawn(|| f.write(128));
        f.wait_until_moving(0);
        let start = Instant::now();
        while f.pool.is_moving(&0) {
            let open = f.is_open(128);
            assert!(!open || !f.pool.is_moving(&0), "129 accounts are open");
            thread::yield_now();
        }
        assert!(
            start.elapsed() > Duration::from_secs(1),
            "it closed at once"
        );
        new.join().unwrap();
    });
    assert!(f.is_open(128));
}
