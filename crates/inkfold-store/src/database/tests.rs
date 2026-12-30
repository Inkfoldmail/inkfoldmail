//! Every database here is a real file, except where only its schema or an error is wanted. What depends on
//! the source runs on both: one that closes the last connection after each lease can hide what one that keeps
//! connections open shows.

use std::fs;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use rusqlite::types::Value;
use rusqlite::{Connection, ffi};

use super::sources::{Access, KeepsOpen, OneAtATime, configure, open};
use super::{
    AccountStore, Created, Databases, Lease, LeaseError, LimitSet, Only, TABLES, resolved,
};
use crate::names::database_path;
use crate::{AccountUuid, StoreError};

mod insert;

const ALICE: AccountUuid = AccountUuid([0xa1; 16]);
const LIMIT: i64 = 1_000;

/// A vault's `/data` for one test, with the directory of one account.
struct Data(PathBuf);

impl Data {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let data = std::env::temp_dir().join(format!("inkfold-account-{}-{n}", std::process::id()));
        if data.exists() {
            fs::remove_dir_all(&data).unwrap(); // left by a run that failed
        }
        let data = Self(data);
        fs::create_dir_all(data.file().parent().unwrap()).unwrap();
        data
    }

    fn file(&self) -> PathBuf {
        database_path(&self.0, ALICE)
    }

    /// A database without a table, as *create* will make it.
    fn empty(&self) -> &Self {
        configure(&Connection::open(self.file()).unwrap()).unwrap();
        self
    }

    /// An empty database, and then this SQL.
    fn with(&self, sql: &str) -> &Self {
        self.empty();
        self.connection().execute_batch(sql).unwrap();
        self
    }

    /// A connection of the test's own.
    fn connection(&self) -> Connection {
        open(&self.0, ALICE, Access::Writer).unwrap()
    }

    /// The store on each of the two sources.
    fn stores(&self) -> [AccountStore; 2] {
        [
            self.store(OneAtATime {
                data: self.0.clone(),
            }),
            self.store(KeepsOpen::new(self.0.clone())),
        ]
    }

    fn store(&self, source: impl Databases + 'static) -> AccountStore {
        AccountStore::open(&self.0, source).unwrap()
    }
}

impl AccountStore {
    /// One of several for a directory, in place of several processes. It holds no place in `OPEN`.
    fn open(data: &Path, databases: impl Databases + 'static) -> Result<Self, StoreError> {
        Ok(Self::on(resolved(data)?, databases, Only(PathBuf::new())))
    }

    fn make_tables(&self, a: AccountUuid, limit: i64) -> Result<(), StoreError> {
        self.make_tables_in_steps(a, limit, &mut |_| ())
    }
}

impl Drop for Data {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).ok();
    }
}

/// Runs SQL on each connection before it hands it over, as a holder with bad manners would have.
struct Spoiled<S>(S, &'static str);

impl<S: Databases> Databases for Spoiled<S> {
    fn writer(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        self.0.writer(a).map(|lease| self.spoil(lease))
    }

    fn reader(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        self.0.reader(a).map(|lease| self.spoil(lease))
    }
}

impl<S> Spoiled<S> {
    fn spoil<'a>(&self, lease: Lease<'a>) -> Lease<'a> {
        lease.0.execute_batch(self.1).unwrap();
        lease
    }
}

/// Everything the schema of a database holds, and all rows of the tables that start with some.
fn content(conn: &Connection) -> Vec<String> {
    [
        "SELECT concat_ws('|', type, name, tbl_name, sql) FROM main.sqlite_schema ORDER BY name",
        "SELECT concat_ws('|', type, last_change, min_retained) FROM state ORDER BY type",
    ]
    .iter()
    .flat_map(|sql| {
        let mut statement = conn.prepare(sql).unwrap();
        let rows = statement.query_map([], |row| row.get(0)).unwrap();
        rows.map(Result::unwrap).collect::<Vec<String>>()
    })
    .collect()
}

fn text(conn: &Connection, sql: &str) -> String {
    conn.query_row(&format!("SELECT CAST(({sql}) AS TEXT)"), [], |row| {
        row.get(0)
    })
    .unwrap()
}

/// The version, the number of things in the schema, and `integrity_check`.
fn state(conn: &Connection) -> (i64, i64, String) {
    let one = |sql| conn.query_row(sql, [], |row| row.get(0)).unwrap();
    let intact = conn
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .unwrap();
    (
        one("PRAGMA user_version"),
        one("SELECT count(*) FROM main.sqlite_schema"),
        intact,
    )
}

/// The store refuses a writer, a reader and the making of the tables on connections that went through `sql`.
fn assert_refused(sql: &'static str, expected: StoreError) {
    for ready in [false, true] {
        let data = Data::new();
        data.empty();
        if ready {
            data.stores()[0].make_tables(ALICE, LIMIT).unwrap();
        }
        let source = OneAtATime {
            data: data.0.clone(),
        };
        let store = data.store(Spoiled(source, sql));
        assert_eq!(store.writer(ALICE).err(), Some(expected), "{sql}");
        assert_eq!(store.reader(ALICE).err(), Some(expected), "{sql}");
        // An account that is not settled gets a writer first. This is the reader's own check.
        store.settled().insert(ALICE);
        assert_eq!(store.reader(ALICE).err(), Some(expected), "{sql}");
        assert_eq!(store.make_tables(ALICE, LIMIT), Err(expected), "{sql}");
        assert_eq!(state(&data.connection()).0, i64::from(ready), "{sql}");
    }
}

#[test]
fn settings_are_in_force_on_every_connection() {
    let data = Data::new();
    data.empty().stores()[0].make_tables(ALICE, LIMIT).unwrap();
    for store in data.stores() {
        // Twice: the second lease of a source that keeps connections open is one that was used before.
        for _ in 0..2 {
            for lease in [store.writer(ALICE).unwrap(), store.reader(ALICE).unwrap()] {
                for (pragma, value) in [
                    ("journal_mode", Value::Text("wal".into())),
                    ("synchronous", Value::Integer(2)),
                    ("foreign_keys", Value::Integer(1)),
                    ("secure_delete", Value::Integer(1)),
                    ("trusted_schema", Value::Integer(0)),
                    ("busy_timeout", Value::Integer(5_000)),
                ] {
                    let found: Value = lease
                        .0
                        .pragma_query_value(None, pragma, |row| row.get(0))
                        .unwrap();
                    assert_eq!(found, value, "{pragma}");
                }
            }
        }
    }
}

#[test]
fn a_connection_without_wal_is_refused() {
    let data = Data::new();
    data.empty();
    data.stores()[0].make_tables(ALICE, LIMIT).unwrap();
    let source = OneAtATime {
        data: data.0.clone(),
    };
    let store = data.store(Spoiled(source, "PRAGMA journal_mode=DELETE"));
    let expected = StoreError::Setting("journal_mode");
    assert_eq!(store.writer(ALICE).err(), Some(expected));
    assert_eq!(store.make_tables(ALICE, LIMIT), Err(expected));
}

#[test]
fn a_connection_without_full_sync_is_refused() {
    for sql in ["PRAGMA synchronous=OFF", "PRAGMA synchronous=NORMAL"] {
        assert_refused(sql, StoreError::Setting("synchronous"));
    }
}

#[test]
fn a_connection_without_foreign_keys_is_refused() {
    let expected = StoreError::Setting("foreign_keys");
    assert_refused("PRAGMA foreign_keys=OFF", expected);
}

#[test]
fn a_connection_without_secure_delete_is_refused() {
    for sql in ["PRAGMA secure_delete=OFF", "PRAGMA secure_delete=FAST"] {
        assert_refused(sql, StoreError::Setting("secure_delete"));
    }
}

#[test]
fn a_connection_that_trusts_the_schema_is_refused() {
    let expected = StoreError::Setting("trusted_schema");
    assert_refused("PRAGMA trusted_schema=ON", expected);
}

#[test]
fn a_connection_that_does_not_wait_is_refused() {
    let expected = StoreError::Setting("busy_timeout");
    assert_refused("PRAGMA busy_timeout=0", expected);
}

/// The quota is a `CHECK`.
#[test]
fn a_connection_that_ignores_checks_is_refused() {
    let expected = StoreError::Setting("ignore_check_constraints");
    assert_refused("PRAGMA ignore_check_constraints=ON", expected);
}

#[test]
fn a_connection_with_temporary_objects_is_refused() {
    for sql in [
        "CREATE TEMP TABLE quota(id)",
        "CREATE TEMP VIEW email AS SELECT 1",
    ] {
        assert_refused(sql, StoreError::TemporaryObjects);
    }
}

const BOB: AccountUuid = AccountUuid([0xb0; 16]);

/// Gives the connection of another account, or a writer in place of a reader.
struct Mistaken {
    source: OneAtATime,
    account: AccountUuid,
}

impl Databases for Mistaken {
    fn writer(&self, _: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        self.source.writer(self.account)
    }

    fn reader(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        self.writer(a)
    }
}

#[test]
fn inv_11_a_connection_to_another_account_is_refused() {
    let data = Data::new();
    let bobs = database_path(&data.0, BOB);
    fs::create_dir(bobs.parent().unwrap()).unwrap();
    for a in [ALICE, BOB] {
        assert_eq!(data.stores()[0].create(a, LIMIT), Created::Made);
    }
    let mistaken = |account| {
        let data = data.0.clone();
        let source = OneAtATime { data };
        Mistaken { source, account }
    };
    let assert_refused = |store: &AccountStore| {
        let expected = StoreError::WrongDatabase;
        assert_eq!(store.writer(ALICE).err(), Some(expected));
        assert_eq!(store.reader(ALICE).err(), Some(expected));
        assert_eq!(store.make_tables(ALICE, 1), Err(expected));
        assert_eq!(store.set_limit(ALICE, 1), LimitSet::Failed);
        assert!(!store.is_settled(ALICE));
        // The reader's own check, without the writer that settles in front of it.
        store.settled().insert(ALICE);
        assert_eq!(store.reader(ALICE).err(), Some(expected));
    };
    assert_refused(&data.store(mistaken(BOB)));
    // A directory that leads to the other account, with a source that does as it should.
    let directory = data.file().parent().unwrap().to_owned();
    fs::remove_dir_all(&directory).unwrap();
    std::os::unix::fs::symlink(bobs.parent().unwrap(), &directory).unwrap();
    for store in data.stores() {
        assert_refused(&store);
    }
    let conn = open(&data.0, BOB, Access::Writer).unwrap();
    assert_eq!(text(&conn, "SELECT limit_bytes FROM quota"), "1000");
}

#[test]
fn a_reader_that_can_write_is_refused() {
    let data = Data::new();
    data.empty().stores()[0].make_tables(ALICE, LIMIT).unwrap();
    let source = OneAtATime {
        data: data.0.clone(),
    };
    let store = data.store(Mistaken {
        source,
        account: ALICE,
    });
    assert_eq!(store.writer(ALICE).err(), None);
    let expected = StoreError::Setting("read_only");
    assert_eq!(store.reader(ALICE).err(), Some(expected));
}

/// Only the store in which a commit failed knows that its account is not settled.
#[test]
fn a_data_directory_has_one_store_at_a_time() {
    let data = Data::new();
    let link = data.0.with_extension("link");
    fs::remove_file(&link).ok();
    std::os::unix::fs::symlink(&data.0, &link).unwrap();
    let new = |path: &PathBuf| {
        let source = OneAtATime {
            data: data.0.clone(),
        };
        AccountStore::new(path, source)
    };
    let store = new(&data.0).unwrap();
    for path in [&data.0, &link] {
        assert_eq!(new(path).err(), Some(StoreError::SecondStore));
    }
    let shared = Arc::clone(&store);
    drop(store);
    assert_eq!(new(&data.0).err(), Some(StoreError::SecondStore));
    drop(shared);
    assert!(new(&link).is_ok());
    fs::remove_file(&link).unwrap();
    let gone = StoreError::Disk(std::io::ErrorKind::NotFound);
    assert_eq!(new(&link).err(), Some(gone));
}

/// The reviewer of T32a left such a trigger on a lease of the pool, and it deleted the rows of the next one.
#[test]
fn a_trigger_left_on_a_kept_connection_is_refused() {
    let trigger = "CREATE TEMP TRIGGER t AFTER INSERT ON main.email BEGIN DELETE FROM email; END";
    let data = Data::new();
    data.empty().stores()[0].make_tables(ALICE, LIMIT).unwrap();
    let expected = Some(StoreError::TemporaryObjects);
    let [_, keeps_open] = data.stores();
    let lease = keeps_open.writer(ALICE).unwrap();
    lease.0.execute_batch(trigger).unwrap();
    drop(lease);
    assert_eq!(keeps_open.writer(ALICE).err(), expected);
    let lease = keeps_open.reader(ALICE).unwrap();
    lease.0.execute_batch(trigger).unwrap();
    drop(lease);
    assert_eq!(keeps_open.reader(ALICE).err(), expected);
}

#[test]
fn a_reader_cannot_write() {
    let data = Data::new();
    data.empty();
    data.stores()[0].make_tables(ALICE, LIMIT).unwrap();
    for store in data.stores() {
        let update = "UPDATE quota SET used_bytes=1";
        let reader = store.reader(ALICE).unwrap();
        let refused = StoreError::from(reader.0.execute(update, []).unwrap_err());
        assert_eq!(refused, StoreError::Database(8)); // SQLITE_READONLY
        assert_eq!(text(&reader.0, "SELECT used_bytes FROM quota"), "0");
    }
}

#[test]
fn a_relative_data_directory_is_refused() {
    for data in ["", "data", "./data", "file:/data", ":memory:"] {
        let source = OneAtATime { data: data.into() };
        let refused = AccountStore::new(data.as_ref(), source).err();
        assert_eq!(refused, Some(StoreError::RelativePath), "{data}");
    }
}

#[test]
fn a_missing_or_short_file_is_no_such_account() {
    let data = Data::new();
    let expected = StoreError::NoSuchAccount;
    let assert_none = || {
        for store in data.stores() {
            assert_eq!(store.writer(ALICE).err(), Some(expected));
            assert_eq!(store.reader(ALICE).err(), Some(expected));
            assert_eq!(store.make_tables(ALICE, LIMIT), Err(expected));
        }
    };
    assert_none();
    assert!(!data.file().exists());
    for length in [0, 1, 99] {
        let bytes = &b"SQLite format 3\0".repeat(7)[..length];
        fs::write(data.file(), bytes).unwrap();
        assert_none();
        assert_eq!(fs::read(data.file()).unwrap(), bytes, "{length}");
    }
    let directory = data.file().parent().unwrap().to_owned();
    assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
    fs::remove_dir_all(&directory).unwrap();
    assert_none();
    assert!(!directory.exists());
}

#[test]
fn inv_11_each_account_has_a_file_of_its_own() {
    let id = AccountUuid([
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ]);
    assert_eq!(
        database_path("/data".as_ref(), id),
        PathBuf::from("/data/accounts/00112233-4455-6677-8899-aabbccddeeff/account.db")
    );

    let mut other = ALICE;
    other.0[15] ^= 1;
    let data = Data::new();
    data.empty().stores()[0].make_tables(ALICE, LIMIT).unwrap();
    for store in data.stores() {
        store.writer(ALICE).unwrap();
        store.reader(ALICE).unwrap();
        let none = Some(StoreError::NoSuchAccount);
        assert_eq!(store.writer(other).err(), none);
        assert_eq!(store.reader(other).err(), none);
    }
}

#[test]
fn a_file_that_is_no_database_is_refused_and_not_changed() {
    let data = Data::new();
    for bytes in [vec![b'x'; 100], vec![0; 8_192]] {
        fs::write(data.file(), &bytes).unwrap();
        for store in data.stores() {
            let expected = StoreError::NoConnection;
            assert_eq!(store.writer(ALICE).err(), Some(expected));
            assert_eq!(store.reader(ALICE).err(), Some(expected));
            assert_eq!(store.make_tables(ALICE, LIMIT), Err(expected));
        }
        assert_eq!(fs::read(data.file()).unwrap(), bytes);
    }
}

#[test]
fn the_tables_are_those_of_the_contract() {
    let contract = Connection::open_in_memory().unwrap();
    contract.execute_batch(TABLES).unwrap();
    let state_rows = ["1|0|0", "2|0|0"];
    for n in 0..2 {
        let data = Data::new();
        let store = &data.empty().stores()[n];
        store.make_tables(ALICE, LIMIT).unwrap();
        let lease = store.writer(ALICE).unwrap();
        let made = content(&lease.0);
        assert_eq!(made, content(&contract));
        assert!(made.ends_with(&state_rows.map(String::from)));
        let quota = "SELECT concat_ws('|', id, limit_bytes, used_bytes) FROM quota";
        assert_eq!(text(&lease.0, quota), "1|1000|0");
        assert_eq!(text(&lease.0, "SELECT count(*) FROM quota"), "1");
        assert_eq!(state(&lease.0).0, 1);
    }
}

#[test]
fn the_quota_refuses_negative_values_and_a_limit_below_the_use() {
    const CHECK: StoreError = StoreError::Database(275); // SQLITE_CONSTRAINT_CHECK
    let data = Data::new();
    data.empty();
    for store in data.stores() {
        assert_eq!(store.make_tables(ALICE, -1), Err(CHECK));
        assert_eq!(state(&data.connection()), (0, 0, "ok".into()));
    }
    let [store, _] = data.stores();
    store.make_tables(ALICE, LIMIT).unwrap();
    let lease = store.writer(ALICE).unwrap();
    let set = |sql| {
        let changed = lease.0.execute(sql, []);
        changed.map_err(StoreError::from)
    };
    assert_eq!(set("UPDATE quota SET used_bytes=1000"), Ok(1));
    assert_eq!(set("UPDATE quota SET used_bytes=1001"), Err(CHECK));
    assert_eq!(set("UPDATE quota SET limit_bytes=999"), Err(CHECK));
    assert_eq!(set("UPDATE quota SET used_bytes=-1"), Err(CHECK));
    assert_eq!(
        set("UPDATE quota SET used_bytes=-2, limit_bytes=-1"),
        Err(CHECK)
    );
    assert_eq!(set("INSERT INTO quota VALUES(2,1,0)"), Err(CHECK));
}

#[test]
fn a_quota_of_zero_is_a_quota() {
    let data = Data::new();
    let [store, _] = data.empty().stores();
    store.make_tables(ALICE, 0).unwrap();
    store.writer(ALICE).unwrap();
}

#[test]
fn version_0_is_not_migrated_and_version_2_is_refused() {
    for (version, expected) in [
        (i32::MIN, StoreError::NotMigrated),
        (-1, StoreError::NotMigrated),
        (0, StoreError::NotMigrated),
        (2, StoreError::DatabaseNewer),
        (i32::MAX, StoreError::DatabaseNewer),
    ] {
        // Without a table, and with those of the contract.
        for tables in ["", TABLES] {
            let data = Data::new();
            data.with(tables);
            data.with(&format!("PRAGMA user_version={version}"));
            let before = state(&data.connection());
            for store in data.stores() {
                assert_eq!(store.writer(ALICE).err(), Some(expected), "{version}");
                assert_eq!(store.reader(ALICE).err(), Some(expected), "{version}");
                store.settled().insert(ALICE); // the reader's own check
                assert_eq!(store.reader(ALICE).err(), Some(expected), "{version}");
            }
            assert_eq!(state(&data.connection()), before, "{version}");
        }
    }
}

#[test]
fn tables_are_made_only_in_an_empty_database() {
    for sql in [
        "CREATE TABLE stranger(x)",
        "CREATE VIEW stranger AS SELECT 1",
        "PRAGMA user_version=1",
        "PRAGMA user_version=2",
        "PRAGMA user_version=-1",
    ] {
        let data = Data::new();
        data.with(sql);
        let before = state(&data.connection());
        for store in data.stores() {
            let refused = store.make_tables(ALICE, LIMIT);
            assert_eq!(refused, Err(StoreError::DatabaseInUse), "{sql}");
            if before.0 == 0 {
                let expected = Some(StoreError::NotMigrated);
                assert_eq!(store.writer(ALICE).err(), expected, "{sql}");
                assert_eq!(store.reader(ALICE).err(), expected, "{sql}");
            }
        }
        assert_eq!(state(&data.connection()), before, "{sql}");
    }
}

#[test]
fn tables_are_not_made_twice() {
    let data = Data::new();
    data.empty();
    let [first, second] = data.stores();
    first.make_tables(ALICE, LIMIT).unwrap();
    for store in [first, second] {
        let refused = store.make_tables(ALICE, 7);
        assert_eq!(refused, Err(StoreError::DatabaseInUse));
        let lease = store.reader(ALICE).unwrap();
        assert_eq!(text(&lease.0, "SELECT limit_bytes FROM quota"), "1000");
    }
}

/// The version comes with the tables, not after them: a stop in between would leave tables with version 0,
/// which nothing repairs.
#[test]
fn the_version_is_set_inside_the_transaction() {
    let data = Data::new();
    let [store, _] = data.empty().stores();
    let mut seen = Vec::new();
    let mut step = |conn: &Connection| {
        let version = state(conn).0;
        seen.push((conn.is_autocommit(), version));
    };
    store.make_tables_in_steps(ALICE, LIMIT, &mut step).unwrap();
    let expected = [
        (true, 0),
        (false, 0),
        (false, 0),
        (false, 0),
        (false, 1),
        (true, 1),
    ];
    assert_eq!(seen, expected);
}

/// So nobody can fill the database between the look at it and the first table.
#[test]
fn the_database_is_locked_before_it_is_looked_at() {
    let data = Data::new();
    let [store, _] = data.empty().stores();
    let other = data.connection();
    other.execute_batch("PRAGMA busy_timeout=0").unwrap();
    let mut answers = Vec::new();
    let mut step = |_: &Connection| {
        let locked = other.execute_batch("BEGIN IMMEDIATE; ROLLBACK");
        answers.push(locked.map_err(StoreError::from));
    };
    store.make_tables_in_steps(ALICE, LIMIT, &mut step).unwrap();
    // Free before the transaction and after the commit, and never between them.
    let busy = Err(StoreError::Busy);
    assert_eq!(answers, [Ok(()), busy, busy, busy, busy, Ok(())]);
}

#[test]
fn why_there_is_no_connection_is_passed_on() {
    struct Refuses(LeaseError);
    impl Databases for Refuses {
        fn writer(&self, _: AccountUuid) -> Result<Lease<'_>, LeaseError> {
            Err(self.0)
        }
        fn reader(&self, _: AccountUuid) -> Result<Lease<'_>, LeaseError> {
            Err(self.0)
        }
    }
    let data = Data::new();
    for (given, expected) in [
        (LeaseError::Busy, StoreError::Busy),
        (LeaseError::NoDatabase, StoreError::NoSuchAccount),
        (LeaseError::NoSpace, StoreError::NoSpace),
        (LeaseError::Failed, StoreError::NoConnection),
    ] {
        let store = data.store(Refuses(given));
        assert_eq!(store.writer(ALICE).err(), Some(expected));
        assert_eq!(store.reader(ALICE).err(), Some(expected));
        assert_eq!(store.make_tables(ALICE, LIMIT), Err(expected));
    }
}

#[test]
fn a_full_and_a_locked_database_are_told_apart() {
    let data = Data::new();
    data.empty();
    let source = OneAtATime {
        data: data.0.clone(),
    };
    let full = data.store(Spoiled(source, "PRAGMA max_page_count=3"));
    assert_eq!(full.make_tables(ALICE, LIMIT), Err(StoreError::NoSpace));
    assert_eq!(state(&data.connection()), (0, 0, "ok".into()));

    let holder = data.connection();
    holder.execute_batch("BEGIN IMMEDIATE").unwrap();
    let source = OneAtATime {
        data: data.0.clone(),
    };
    let locked = data.store(Spoiled(source, "PRAGMA busy_timeout=1"));
    assert_eq!(locked.make_tables(ALICE, LIMIT), Err(StoreError::Busy));
    holder.execute_batch("ROLLBACK").unwrap();
    locked.make_tables(ALICE, LIMIT).unwrap();
}

#[test]
fn every_kind_of_busy_is_busy() {
    for code in [
        ffi::SQLITE_BUSY,
        ffi::SQLITE_BUSY_RECOVERY,
        ffi::SQLITE_BUSY_SNAPSHOT,
    ] {
        let error = rusqlite::Error::SqliteFailure(ffi::Error::new(code), None);
        assert_eq!(StoreError::from(error), StoreError::Busy, "{code}");
    }
}

#[test]
fn inv_7_an_error_repeats_no_path_and_no_stored_value() {
    const MARKER: &str = "xyzzy-marker";
    let path = std::env::temp_dir().join(MARKER).join("account.db");
    let unopened = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY);
    let conn = Connection::open_in_memory().unwrap();
    let raised = conn.execute_batch(&format!(
        "CREATE TABLE t(x); INSERT INTO t VALUES('{MARKER}');
         CREATE TRIGGER r BEFORE DELETE ON t BEGIN SELECT RAISE(ABORT, '{MARKER}'); END;
         DELETE FROM t;"
    ));
    let faulty = conn.execute_batch(&format!("SELECT '{MARKER}' FROM"));
    let sql = conn.prepare(&format!("SELECT \"{MARKER}\" FROM t, t2"));
    for error in [
        unopened.unwrap_err(),
        raised.unwrap_err(),
        faulty.unwrap_err(),
        sql.err().unwrap(),
    ] {
        let error = StoreError::from(error);
        assert!(matches!(error, StoreError::Database(_)), "{error:?}");
        assert!(!format!("{error:?} {error}").contains(MARKER));
    }

    // The same through the store: a marker in the path, in the schema and in a row.
    let data = Data(std::env::temp_dir().join(format!("{MARKER}-{}", std::process::id())));
    fs::create_dir_all(data.file().parent().unwrap()).unwrap();
    let mut errors = vec![data.stores()[0].writer(ALICE).err()];
    data.with(&format!("CREATE TABLE t AS SELECT '{MARKER}' AS x"));
    errors.push(data.stores()[0].writer(ALICE).err());
    errors.push(data.stores()[0].make_tables(ALICE, LIMIT).err());
    fs::write(data.file(), MARKER.repeat(20)).unwrap();
    errors.push(data.stores()[0].writer(ALICE).err());
    for error in errors {
        let error = error.unwrap();
        assert!(!format!("{error:?} {error}").contains(MARKER), "{error}");
    }
}

/// Tells a child where to work and at which step to stop, as `<source>:<step>:<directory>`.
const CHILD: &str = "INKFOLD_STORE_CRASH";
const SIGABRT: i32 = 6;

/// Stops a process at every step. This shows nothing about a power cut: what the process wrote reaches the
/// disk all the same.
#[test]
fn a_crash_while_the_tables_are_made_leaves_version_0_or_1() {
    if let Ok(value) = std::env::var(CHILD) {
        let mut parts = value.splitn(3, ':');
        let mut next = || parts.next().unwrap();
        let source: usize = next().parse().unwrap();
        let last: usize = next().parse().unwrap();
        // Not dropped: the parent looks at the directory.
        let data = std::mem::ManuallyDrop::new(Data(next().into()));
        let mut passed = 0;
        let mut step = |_: &Connection| {
            if passed == last {
                std::process::abort();
            }
            passed += 1;
        };
        data.stores()[source]
            .make_tables_in_steps(ALICE, LIMIT, &mut step)
            .unwrap();
        return;
    }
    // Before the transaction, in it, after the tables, the quota and the version, after the commit.
    let left = [0, 0, 0, 0, 0, 1];
    for source in 0..2 {
        for step in 0..=left.len() {
            let data = Data::new();
            data.empty();
            let child = Command::new(std::env::current_exe().unwrap())
                .args([
                    "database::tests::a_crash_while_the_tables_are_made_leaves_version_0_or_1",
                    "--exact",
                ])
                .env(CHILD, format!("{source}:{step}:{}", data.0.display()))
                .output()
                .unwrap();
            if step == left.len() {
                assert!(child.status.success(), "a step is not covered");
                assert!(String::from_utf8_lossy(&child.stdout).contains("1 passed"));
            } else {
                assert_eq!(child.status.signal(), Some(SIGABRT), "{child:?}");
            }

            let conn = data.connection();
            let (version, objects, intact) = state(&conn);
            assert_eq!(intact, "ok", "step {step}");
            assert_eq!(version, *left.get(step).unwrap_or(&1), "step {step}");
            assert_eq!(objects > 0, version == 1, "step {step}");
            drop(conn);

            // A new process goes on from there.
            let [store, _] = data.stores();
            let again = store.make_tables(ALICE, LIMIT);
            if version == 0 {
                again.unwrap();
            } else {
                assert_eq!(again, Err(StoreError::DatabaseInUse), "step {step}");
            }
            let whole = Connection::open_in_memory().unwrap();
            whole.execute_batch(TABLES).unwrap();
            let lease = store.writer(ALICE).unwrap();
            assert_eq!(content(&lease.0), content(&whole), "step {step}");
            assert_eq!(text(&lease.0, "SELECT limit_bytes FROM quota"), "1000");
        }
    }
}
