//! Every database here is a real file below `target`, made and opened by the calls of the product.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Barrier;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use rusqlite::types::Value;
use zeroize::Zeroizing;

use super::*;

mod admin;
mod audit;
mod close;
mod intents;
mod joining;
mod lookup;
mod member;
mod outbound;
mod routes;
mod submission_keys;
mod version;

const ANNA: AccountId = AccountId([0xa1; 16]);
const BEN: AccountId = AccountId([0xb2; 16]);
const ANNAS: DeviceId = DeviceId([1; 16]);
const ANNAS_OTHER: DeviceId = DeviceId([2; 16]);
/// Differs from Anna's in the last byte only.
const BENS: DeviceId = DeviceId([1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 3]);
const UNKNOWN: DeviceId = DeviceId([9; 16]);

/// The key of the Directory in these tests.
const DIR_KEY: [u8; 32] = [0x11; 32];

fn dir_key() -> Zeroizing<[u8; 32]> {
    Zeroizing::new(DIR_KEY)
}

fn names(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

/// The owner with whom an install is founded here.
fn founder() -> NewInvite {
    NewInvite {
        account: AccountId([0x01; 16]),
        has_folder: false,
        key: [0x01; 32],
        login: "owner@example.org".into(),
        role: Role::Owner,
        quota: QuotaLimit::new(5).unwrap(),
        outbound_per_day: QuotaLimit::new(6).unwrap(),
        lifetime: Lifetime::new(100).unwrap(),
    }
}

/// `init` with `example.org`, the domain 1, `pending`, and then without its owner: the install has its key and its
/// domain and no account. Its log holds three entries.
fn emptied(dir: &Dir) -> Founding {
    let init = Founding::create(&dir.file(), 5).unwrap();
    let made = init.found(&dir_key(), &names(&["example.org"]), &founder(), 1_000);
    assert_eq!(made, Ok(Ok(1_100)));
    assert_eq!(init.remove_owner(1_000), Ok(Ok(OwnerRemoved::Unused)));
    init
}

/// A directory of its own for one test, removed at the end.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let exe = std::env::current_exe().unwrap();
        let next = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("{}-{next}", std::process::id());
        let path = exe.parent().unwrap().join("system-tests").join(name);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn file(&self) -> PathBuf {
        self.0.join("system.db")
    }

    /// Anna with two devices and Ben with one, none of them revoked.
    fn with_devices(&self) -> SystemDb {
        self.with_devices_in(&MIGRATIONS)
    }

    /// The same in the version that this list ends at.
    fn with_devices_in(&self, list: &[Migration<'_>]) -> SystemDb {
        let db = SystemDb::create_with(&self.file(), 5, list).unwrap();
        add_people(&db);
        db
    }
}

fn add_people(db: &SystemDb) {
    let conn = lock(&db.writer);
    for (AccountId(id), login, role) in [(ANNA, "anna", "owner"), (BEN, "ben", "member")] {
        conn.execute(
            "INSERT INTO account VALUES(?1, ?2, ?3, 'active', 1, 1, NULL, 1)",
            (id, login, role),
        )
        .unwrap();
    }
    for (DeviceId(device), AccountId(account)) in [(ANNAS, ANNA), (ANNAS_OTHER, ANNA), (BENS, BEN)]
    {
        conn.execute(
            "INSERT INTO device_index(device_id, account_uuid) VALUES(?1, ?2)",
            [device, account],
        )
        .unwrap();
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).ok();
    }
}

/// Changes the database as no code of the product can: without the `CHECK`s and the references.
fn damage(db: &SystemDb, sql: &str) {
    let conn = lock(&db.writer);
    conn.execute_batch("PRAGMA ignore_check_constraints=ON; PRAGMA foreign_keys=OFF;")
        .unwrap();
    conn.execute_batch(sql).unwrap();
    conn.execute_batch("PRAGMA ignore_check_constraints=OFF; PRAGMA foreign_keys=ON;")
        .unwrap();
}

/// Every row of the two tables.
fn rows(db: &SystemDb) -> Vec<Vec<Value>> {
    let conn = lock(&db.writer);
    let mut found = Vec::new();
    for table in ["account", "device_index"] {
        let sql = format!("SELECT * FROM {table} ORDER BY 1");
        let mut statement = conn.prepare(&sql).unwrap();
        let columns = statement.column_count();
        let read = statement
            .query_map([], |row| (0..columns).map(|i| row.get(i)).collect())
            .unwrap();
        found.extend(read.map(Result::unwrap));
    }
    found
}

fn revoked(db: &SystemDb, id: DeviceId) -> bool {
    db.device(id).unwrap().unwrap().revoked
}

fn revoke(db: &SystemDb, id: DeviceId) -> Revoked {
    db.revoke(ReusedDevice::new(id), 7).unwrap()
}

#[test]
fn the_migration_is_the_contract() {
    let contract = include_str!("../../../../spec/system.sql");
    let second = contract.find("-- system.db, version 2").unwrap();
    let third = contract.find("-- system.db, version 3").unwrap();
    let fourth = contract.find("-- system.db, version 4").unwrap();
    let fifth = contract.find("-- system.db, version 5").unwrap();
    let sixth = contract.find("-- system.db, version 6").unwrap();
    assert_eq!(MIGRATIONS.map(|file| file.version), [1, 2, 3, 4, 5, 6]);
    assert_eq!(MIGRATIONS[0].sql, &contract[..second]);
    assert_eq!(MIGRATIONS[1].sql, &contract[second..third]);
    assert_eq!(MIGRATIONS[2].sql, &contract[third..fourth]);
    assert_eq!(MIGRATIONS[3].sql, &contract[fourth..fifth]);
    assert_eq!(MIGRATIONS[4].sql, &contract[fifth..sixth]);
    assert_eq!(MIGRATIONS[5].sql, &contract[sixth..]);
}

/// As each of the versions 1 to 6, one row each.
#[test]
fn a_new_database_is_logged_as_version_1_and_opening_it_again_changes_nothing() {
    let dir = Dir::new();
    let db = dir.with_devices();
    let before = rows(&db);
    drop(db);
    for _ in 0..2 {
        let db = SystemDb::open(&dir.file()).unwrap();
        assert_eq!(rows(&db), before);
        let log: String = lock(&db.reader)
            .query_row(
                "SELECT group_concat(db||version||':'||applied) FROM migration",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            log,
            "system1:5,system2:5,system3:5,system4:5,system5:5,system6:5"
        );
    }
}

#[test]
fn a_missing_file_is_an_error_and_stays_missing() {
    let dir = Dir::new();
    let missing = Some(SystemError::Database(Error::NoDatabase));
    assert_eq!(SystemDb::open(&dir.file()).err(), missing);
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 0);
}

#[test]
fn a_file_that_is_no_system_database_is_refused_and_gets_no_tables() {
    for sql in [
        // What a crash between making the file and its first migration leaves.
        "",
        "CREATE TABLE other(x)",
        // `auth.db` has a table of this name too.
        "CREATE TABLE migration(db TEXT, version INTEGER, applied INTEGER); \
         INSERT INTO migration VALUES('auth',1,5)",
    ] {
        let dir = Dir::new();
        let conn = crate::create_database(&dir.file()).unwrap();
        conn.execute_batch(sql).unwrap();
        let schema = |conn: &Connection| -> i64 {
            conn.query_row("SELECT count(*) FROM sqlite_schema", [], |row| row.get(0))
                .unwrap()
        };
        let before = schema(&conn);
        let refused = SystemDb::open(&dir.file()).err();
        assert_eq!(refused, Some(SystemError::Database(Error::NoDatabase)));
        assert_eq!(schema(&conn), before, "{sql}");
    }
}

#[test]
fn a_file_of_another_version_is_refused_and_not_changed() {
    for (sql, error) in [
        (
            "INSERT INTO migration VALUES('system',7,5)",
            Error::DatabaseNewer,
        ),
        (
            "UPDATE migration SET version=7 WHERE version=2",
            Error::MigrationLog,
        ),
        ("DELETE FROM migration WHERE version=1", Error::MigrationLog),
    ] {
        let dir = Dir::new();
        let db = dir.with_devices();
        damage(&db, sql);
        let before = rows(&db);
        let refused = SystemDb::open(&dir.file()).err();
        assert_eq!(refused, Some(SystemError::Database(error)));
        assert_eq!(rows(&db), before);
    }
}

#[test]
fn creating_never_touches_a_file_that_exists() {
    let dir = Dir::new();
    let db = dir.with_devices();
    let before = rows(&db);
    let refused = SystemDb::create(&dir.file(), 5).err();
    assert_eq!(refused, Some(SystemError::Database(Error::DatabaseExists)));
    assert_eq!(rows(&db), before);
}

#[test]
fn a_failed_creation_leaves_no_file() {
    let dir = Dir::new();
    let faulty = [Migration {
        version: 1,
        sql: "CREATE TABLE t(x); no SQL",
    }];
    let refused = SystemDb::create_with(&dir.file(), 5, &faulty).err();
    assert!(matches!(
        refused,
        Some(SystemError::Database(Error::Migration { version: 1, .. }))
    ));
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 0);
}

/// SCR-063, test 2, and the two other `NOT NULL` columns of numbers.
#[test]
fn the_tables_refuse_what_they_should() {
    let dir = Dir::new();
    let db = dir.with_devices();
    let before = rows(&db);
    let conn = lock(&db.writer);
    for sql in [
        "INSERT INTO account VALUES(zeroblob(16),'anna','member','active',1,1,NULL,1)",
        "INSERT INTO account SELECT uuid,'carl',role,state,1,1,NULL,1 FROM account",
        "INSERT INTO account VALUES(zeroblob(16),'carl','root','active',1,1,NULL,1)",
        "INSERT INTO account VALUES(zeroblob(16),'carl','member','gone',1,1,NULL,1)",
        "INSERT INTO account VALUES(zeroblob(16),NULL,'member','active',1,1,NULL,1)",
        "INSERT INTO account VALUES(zeroblob(16),'carl','member','active',NULL,1,NULL,1)",
        "INSERT INTO account VALUES(zeroblob(16),'carl','member','active',1,NULL,NULL,1)",
        "INSERT INTO device_index(device_id, account_uuid, cert_serial, revoked) VALUES(zeroblob(16),zeroblob(16),NULL,0)",
        "INSERT INTO device_index(device_id, account_uuid, cert_serial, revoked) SELECT device_id,account_uuid,NULL,0 FROM device_index",
        "INSERT INTO device_index(device_id, account_uuid, cert_serial, revoked) VALUES(zeroblob(16),NULL,NULL,0)",
        "INSERT INTO device_index(device_id, account_uuid, cert_serial, revoked) SELECT zeroblob(16),uuid,NULL,NULL FROM account LIMIT 1",
        "DELETE FROM account",
        "INSERT INTO migration VALUES(NULL,2,5)",
    ] {
        let error = conn.execute(sql, []).unwrap_err();
        let refused = error.sqlite_error_code();
        assert_eq!(
            refused,
            Some(rusqlite::ErrorCode::ConstraintViolation),
            "{sql}"
        );
    }
    drop(conn);
    assert_eq!(rows(&db), before);
}

#[test]
fn a_device_is_reported_with_its_own_account_and_no_other() {
    let dir = Dir::new();
    let db = dir.with_devices();
    lock(&db.writer)
        .execute("UPDATE account SET state='suspended' WHERE login='ben'", [])
        .unwrap();
    let annas = Device {
        account: ANNA,
        revoked: false,
        state: AccountState::Active,
        role: Role::Owner,
    };
    let bens = Device {
        account: BEN,
        revoked: false,
        state: AccountState::Suspended,
        role: Role::Member,
    };
    assert!(db.device(ANNAS).unwrap() == Some(annas));
    assert!(db.device(ANNAS_OTHER).unwrap() == Some(annas));
    assert!(db.device(BENS).unwrap() == Some(bens));
    assert!(db.device(UNKNOWN).unwrap().is_none());
    // The id of an account is no device.
    assert!(db.device(DeviceId(ANNA.0)).unwrap().is_none());

    assert_eq!(revoke(&db, BENS), Revoked::Now);
    assert!(db.device(ANNAS).unwrap() == Some(annas));
    assert!(
        db.device(BENS).unwrap()
            == Some(Device {
                revoked: true,
                ..bens
            })
    );
}

#[test]
fn every_state_and_role_of_the_contract_is_read_as_itself() {
    let dir = Dir::new();
    let db = dir.with_devices();
    for (text, state) in [
        ("invited", AccountState::Invited),
        ("active", AccountState::Active),
        ("suspended", AccountState::Suspended),
        ("offboarding", AccountState::Offboarding),
        ("deleted", AccountState::Deleted),
    ] {
        lock(&db.writer)
            .execute("UPDATE account SET state=?1", [text])
            .unwrap();
        assert_eq!(db.device(ANNAS).unwrap().unwrap().state, state);
    }
    for (text, role) in [
        ("owner", Role::Owner),
        ("admin", Role::Admin),
        ("member", Role::Member),
    ] {
        lock(&db.writer)
            .execute("UPDATE account SET role=?1", [text])
            .unwrap();
        assert_eq!(db.device(ANNAS).unwrap().unwrap().role, role);
    }
}

#[test]
fn a_damaged_row_is_an_error_and_never_an_active_account() {
    for sql in [
        "UPDATE account SET state='Active'",
        "UPDATE account SET state=CAST('active' AS BLOB)",
        "UPDATE account SET role='root'",
        "UPDATE account SET role=x'00'",
        // A device of no account, with an id that is one, is too short, or is text.
        "UPDATE device_index SET account_uuid=zeroblob(16)",
        "UPDATE device_index SET account_uuid=x'a1a1a1'",
        "UPDATE device_index SET account_uuid='sixteen letters!'",
        // The same with an account that has the wrong id too.
        "UPDATE account SET uuid=x'a1a1a1' WHERE login='anna'; \
         UPDATE device_index SET account_uuid=x'a1a1a1'",
        "UPDATE account SET uuid='sixteen letters!' WHERE login='anna'; \
         UPDATE device_index SET account_uuid='sixteen letters!'",
    ] {
        let dir = Dir::new();
        let db = dir.with_devices();
        damage(&db, sql);
        assert!(
            db.device(ANNAS).err() == Some(SystemError::DamagedRow),
            "{sql}"
        );
    }
}

/// One such row stops neither the vault nor the devices beside it.
#[test]
fn an_id_that_is_no_blob_of_16_bytes_is_counted_and_never_a_device() {
    let damaged = Err(SystemError::DamagedRow);
    let nothing = Ok(false);
    // How many ids are wrong, and whether Anna's and Ben's devices are there afterwards.
    for (sql, count, annas, bens) in [
        ("", 0, Ok(true), Ok(true)),
        // The same bytes as text.
        (
            "UPDATE device_index SET device_id=CAST(device_id AS TEXT)",
            3,
            nothing,
            nothing,
        ),
        (
            "UPDATE device_index SET device_id=substr(device_id,1,15) \
             WHERE device_id=x'01010101010101010101010101010101'",
            1,
            nothing,
            Ok(true),
        ),
        (
            "UPDATE device_index SET device_id=CAST(device_id||x'00' AS BLOB)",
            3,
            nothing,
            nothing,
        ),
        (
            "UPDATE device_index SET device_id=NULL",
            3,
            nothing,
            nothing,
        ),
        // The device names an account that is not there under its id.
        (
            "UPDATE account SET uuid=NULL WHERE login='ben'",
            1,
            Ok(true),
            damaged,
        ),
        // The id of the account in its own row and in that of the device.
        (
            "UPDATE account SET uuid=x'b2b2b2' WHERE login='ben'; \
             UPDATE device_index SET account_uuid=x'b2b2b2' WHERE account_uuid=x'b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2'",
            2,
            Ok(true),
            damaged,
        ),
    ] {
        let dir = Dir::new();
        let db = dir.with_devices();
        damage(&db, sql);
        drop(db);
        let db = SystemDb::open(&dir.file()).unwrap();
        let damaged = Damaged {
            ids: count,
            intents: 0,
        };
        assert_eq!(db.damaged(), Ok(damaged), "{sql}");
        for (id, expected) in [(ANNAS, annas), (BENS, bens)] {
            let found = db.device(id).map(|device| device.is_some());
            assert_eq!(found, expected, "{sql}");
        }
        if annas == nothing {
            assert_eq!(revoke(&db, ANNAS), Revoked::NoSuchDevice, "{sql}");
        }
    }
}

/// Root may write a file of mode 0444. So the test asks whether this process may, and `open` has to
/// agree: a database that opens is one in which a device can be revoked.
#[test]
fn a_database_that_cannot_be_written_does_not_open() {
    let dir = Dir::new();
    drop(dir.with_devices());
    fs::set_permissions(dir.file(), fs::Permissions::from_mode(0o444)).unwrap();
    let may_write = fs::OpenOptions::new().write(true).open(dir.file()).is_ok();
    match SystemDb::open(&dir.file()) {
        Ok(db) => {
            assert!(may_write, "opened, and cannot revoke");
            assert_eq!(revoke(&db, ANNAS), Revoked::Now);
        }
        Err(error) => assert_eq!((error, may_write), (SystemError::ReadOnly, false)),
    }
}

/// Opening a file of mode 0444 leaves a `-wal` and a `-shm` of that mode. With the right to write given back
/// to `system.db` alone, `SQLite` calls the connection writable, and every write fails. Root is asked for as
/// in the test above.
#[test]
fn a_database_whose_wal_cannot_be_written_does_not_open() {
    let dir = Dir::new();
    drop(dir.with_devices());
    let set_mode = |mode| fs::set_permissions(dir.file(), fs::Permissions::from_mode(mode));
    set_mode(0o444).unwrap();
    let may_write = fs::OpenOptions::new().write(true).open(dir.file()).is_ok();
    assert_eq!(SystemDb::open(&dir.file()).is_ok(), may_write);
    set_mode(0o644).unwrap();
    // Twice: a restart does not help.
    for expected in [Revoked::Now, Revoked::Already] {
        match SystemDb::open(&dir.file()) {
            Ok(db) => {
                assert!(may_write, "opened, and cannot revoke");
                assert_eq!(revoke(&db, ANNAS), expected);
            }
            Err(error) => assert_eq!((error, may_write), (SystemError::ReadOnly, false)),
        }
    }
}

/// The length of the log beside the database, 0 if there is none.
fn log_length(dir: &Dir) -> u64 {
    fs::metadata(dir.0.join("system.db-wal")).map_or(0, |file| file.len())
}

#[test]
fn what_stands_in_the_log_is_settled_by_open_also_beside_an_idle_connection() {
    let dir = Dir::new();
    let first = dir.with_devices();
    assert_eq!(revoke(&first, ANNAS), Revoked::Now);
    assert!(log_length(&dir) > 0);

    let second = SystemDb::open(&dir.file()).unwrap();
    assert_eq!(log_length(&dir), 0);
    assert_eq!(revoke(&second, ANNAS), Revoked::Already);
    // The first goes on as before, and each sees what the other writes.
    assert!(revoked(&first, ANNAS));
    assert_eq!(revoke(&first, BENS), Revoked::Now);
    assert!(revoked(&second, BENS));
}

/// Takes the 5 seconds that `SQLite` waits for the reader.
#[test]
fn a_log_that_cannot_be_settled_is_an_error_of_open() {
    let dir = Dir::new();
    let db = dir.with_devices();
    assert_eq!(revoke(&db, ANNAS), Revoked::Now);
    let reader = crate::open_database(&dir.file()).unwrap();
    reader
        .execute_batch("BEGIN; SELECT * FROM device_index;")
        .unwrap();
    let code = ffi::SQLITE_BUSY;
    let busy = Some(SystemError::Database(Error::Sqlite { code }));
    assert_eq!(SystemDb::open(&dir.file()).err(), busy);

    reader.execute_batch("COMMIT").unwrap();
    let again = SystemDb::open(&dir.file()).unwrap();
    assert_eq!(revoke(&again, ANNAS), Revoked::Already);
}

/// A revocation is on disk before `revoke` returns only with `synchronous=FULL`, which is 2.
#[test]
fn a_database_syncs_each_commit() {
    let dir = Dir::new();
    let made = SystemDb::create(&dir.file(), 5).unwrap();
    let opened = SystemDb::open(&dir.file()).unwrap();
    for db in [&made, &opened] {
        let value: i64 = lock(&db.writer)
            .pragma_query_value(None, "synchronous", |row| row.get(0))
            .unwrap();
        assert_eq!(value, 2);
    }
}

/// At every step of `revoke`, which holds the writer from the first to the last.
#[test]
fn a_lookup_does_not_wait_for_a_revoke() {
    let dir = Dir::new();
    let db = dir.with_devices();
    let mut seen = Vec::new();
    std::thread::scope(|scope| {
        db.revoke_in_steps(ReusedDevice::new(ANNAS), 7, &mut || {
            let (answer, answered) = std::sync::mpsc::channel();
            let db = &db;
            scope.spawn(move || answer.send(revoked(db, ANNAS)));
            // A lookup that waits goes on when `revoke` ends, so the test fails and does not hang.
            seen.push(answered.recv_timeout(Duration::from_secs(10)));
        })
        .unwrap();
    });
    assert_eq!(seen, [Ok(false), Ok(false), Ok(false), Ok(true)]);
}

#[test]
fn whatever_is_not_0_is_revoked() {
    for value in ["1", "7", "-1", "0.5", "'no'", "x''"] {
        let dir = Dir::new();
        let db = dir.with_devices();
        damage(&db, &format!("UPDATE device_index SET revoked={value}"));
        assert!(revoked(&db, ANNAS), "{value}");
        let before = rows(&db);
        assert_eq!(revoke(&db, ANNAS), Revoked::Already, "{value}");
        assert_eq!(rows(&db), before, "{value}");
    }
}

#[test]
fn revoking_changes_one_flag_once_and_is_seen_at_once() {
    let dir = Dir::new();
    let db = dir.with_devices();
    // Another connection to the same file, which has read it before.
    let other = SystemDb::open(&dir.file()).unwrap();
    assert!(!revoked(&db, ANNAS) && !revoked(&other, ANNAS));
    let mut expected = rows(&db);

    assert_eq!(revoke(&db, UNKNOWN), Revoked::NoSuchDevice);
    assert_eq!(rows(&db), expected);

    assert_eq!(revoke(&db, ANNAS), Revoked::Now);
    assert!(revoked(&db, ANNAS) && revoked(&other, ANNAS));
    // Two accounts come first, then the devices in the order of their ids.
    assert_eq!(expected[2][0], Value::Blob(ANNAS.0.into()));
    expected[2][3] = Value::Integer(1);
    assert_eq!(rows(&db), expected);

    assert_eq!(revoke(&db, ANNAS), Revoked::Already);
    assert_eq!(revoke(&other, ANNAS), Revoked::Already);
    assert_eq!(rows(&db), expected);
}

#[test]
fn of_two_revokes_at_once_one_is_the_first() {
    let dir = Dir::new();
    let db = dir.with_devices();
    let other = SystemDb::open(&dir.file()).unwrap();
    // Over one value, where the lock of the writer orders them, and over two, where `SQLite` does.
    for second in [&db, &other] {
        for _ in 0..50 {
            damage(&db, "UPDATE device_index SET revoked=0");
            let start = Barrier::new(2);
            let run = |db| {
                start.wait();
                revoke(db, ANNAS)
            };
            let answers = std::thread::scope(|scope| {
                let first = scope.spawn(|| run(&db));
                let second = run(second);
                [first.join().unwrap(), second]
            });
            assert!(
                answers == [Revoked::Now, Revoked::Already]
                    || answers == [Revoked::Already, Revoked::Now],
                "{answers:?}"
            );
            assert!(revoked(&db, ANNAS) && !revoked(&db, BENS));
        }
    }
}

#[test]
fn a_revoke_that_cannot_write_is_an_error_and_works_later() {
    let dir = Dir::new();
    let db = dir.with_devices();
    lock(&db.writer).busy_timeout(Duration::ZERO).unwrap();
    let other = crate::open_database(&dir.file()).unwrap();
    other.execute_batch("BEGIN IMMEDIATE").unwrap();
    let busy = db.revoke(ReusedDevice::new(ANNAS), 7);
    let code = ffi::SQLITE_BUSY;
    assert_eq!(busy, Err(SystemError::Database(Error::Sqlite { code })));
    // A reader does not wait for the writer.
    assert!(!revoked(&db, ANNAS));
    other.execute_batch("ROLLBACK").unwrap();
    assert_eq!(revoke(&db, ANNAS), Revoked::Now);
}

/// A reference that is checked only at the `COMMIT`, and a trigger that breaks it when a device is revoked.
#[test]
fn a_revoke_whose_commit_fails_is_an_error_and_works_later() {
    let dir = Dir::new();
    let db = dir.with_devices();
    lock(&db.writer)
        .execute_batch(
            "CREATE TABLE late(x REFERENCES account DEFERRABLE INITIALLY DEFERRED);
             CREATE TRIGGER breaks AFTER UPDATE ON device_index BEGIN INSERT INTO late VALUES(x'00'); END;",
        )
        .unwrap();
    let before = rows(&db);
    let code = ffi::SQLITE_CONSTRAINT_FOREIGNKEY;
    let failed = db.revoke(ReusedDevice::new(ANNAS), 7);
    assert_eq!(failed, Err(SystemError::Database(Error::Sqlite { code })));
    assert_eq!(rows(&db), before);
    lock(&db.writer)
        .execute_batch("DROP TRIGGER breaks")
        .unwrap();
    assert_eq!(revoke(&db, ANNAS), Revoked::Now);
}

/// Tells a child where to work and at which step to stop, as `<step>:<directory>`.
const CHILD: &str = "SYSTEM_CRASH";

/// Stops a process inside `revoke`. This proves nothing about a power cut: what the process wrote reaches
/// the disk all the same.
#[test]
fn a_crash_before_the_commit_revokes_nothing_and_one_after_it_does() {
    const SIGABRT: i32 = 6;
    if let Ok(value) = std::env::var(CHILD) {
        let (step, dir) = value.split_once(':').unwrap();
        let mut left: usize = step.parse().unwrap();
        let db = SystemDb::open(&PathBuf::from(dir).join("system.db")).unwrap();
        db.revoke_in_steps(ReusedDevice::new(ANNAS), 7, &mut || {
            if left == 0 {
                std::process::abort();
            }
            left -= 1;
        })
        .unwrap();
        return;
    }
    // In the transaction, after the change, after the entry, after the commit; the last child comes to its end.
    for (step, is_revoked) in [false, false, false, true, true].into_iter().enumerate() {
        let dir = Dir::new();
        let db = dir.with_devices();
        let mut expected = rows(&db);
        drop(db);
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "system::tests::a_crash_before_the_commit_revokes_nothing_and_one_after_it_does",
                "--exact",
                "--nocapture",
            ])
            .env(CHILD, format!("{step}:{}", dir.0.to_str().unwrap()))
            .output()
            .unwrap();
        if step == 4 {
            assert!(child.status.success(), "{child:?}");
            assert!(String::from_utf8_lossy(&child.stdout).contains("1 passed"));
        } else {
            assert_eq!(child.status.signal(), Some(SIGABRT), "{child:?}");
        }

        // The change of a process that died after its commit stands only in the log until then.
        assert_eq!(log_length(&dir) > 0, step == 3, "step {step}");
        let db = SystemDb::open(&dir.file()).unwrap();
        assert_eq!(log_length(&dir), 0, "step {step}");
        expected[2][3] = Value::Integer(is_revoked.into());
        assert_eq!(rows(&db), expected, "step {step}");
        assert_eq!(revoked(&db, ANNAS), is_revoked, "step {step}");
        assert_eq!(audit::entries(&db), i64::from(is_revoked), "step {step}");
        let again = [Revoked::Now, Revoked::Already][usize::from(is_revoked)];
        assert_eq!(revoke(&db, ANNAS), again, "step {step}");
        assert_eq!(audit::entries(&db), 1, "step {step}");
    }
}

#[test]
fn inv_7_an_error_shows_no_path_and_no_value() {
    let dir = Dir::new();
    let marked = dir.0.join("canary-4711.db");
    let db = dir.with_devices();
    damage(&db, "UPDATE account SET state='canary-4711'");
    for error in [
        SystemDb::open(&marked).err().unwrap(),
        db.device(ANNAS).err().unwrap(),
    ] {
        let shown = format!("{error} {error:?}");
        assert!(!shown.contains("canary"), "{shown}");
        assert_ne!(error.to_string(), "");
        assert!(std::error::Error::source(&error).is_none());
    }
}

/// Not a check: prints what the calls cost with 250 accounts of 4 devices.
/// `cargo test -p inkfold-tenancy --release -- --ignored --nocapture the_cost`
#[test]
#[ignore = "a measurement"]
fn the_cost_of_the_calls() {
    let dir = Dir::new();
    let start = std::time::Instant::now();
    let db = SystemDb::create(&dir.file(), 5).unwrap();
    println!("create: {:?}", start.elapsed());
    let id = |n: u128| n.to_be_bytes();
    for n in 1..=250 {
        lock(&db.writer)
            .execute(
                "INSERT INTO account VALUES(?1, ?2, 'member', 'active', 1, 1, NULL, 1)",
                (id(n), n.to_string()),
            )
            .unwrap();
        for device in 0..4 {
            lock(&db.writer)
                .execute(
                    "INSERT INTO device_index(device_id, account_uuid) VALUES(?1, ?2)",
                    [id(n * 4 + device), id(n)],
                )
                .unwrap();
        }
    }
    drop(db);
    let start = std::time::Instant::now();
    let db = SystemDb::open(&dir.file()).unwrap();
    println!("open: {:?}", start.elapsed());
    let start = std::time::Instant::now();
    for n in 4..1004 {
        assert!(!revoked(&db, DeviceId(id(n))));
    }
    println!("1000 lookups: {:?}", start.elapsed());
    for (expected, what) in [(Revoked::Now, "first"), (Revoked::Already, "again")] {
        let start = std::time::Instant::now();
        for n in 4..1004 {
            assert_eq!(revoke(&db, DeviceId(id(n))), expected);
        }
        println!("1000 revokes, {what}: {:?}", start.elapsed());
    }
    drop(db);
    println!("file: {} bytes", fs::metadata(dir.file()).unwrap().len());
}

/// Every file in the directory, with its bytes.
fn contents(dir: &Dir) -> Vec<(PathBuf, Vec<u8>)> {
    let mut found: Vec<_> = fs::read_dir(&dir.0)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .map(|path| (path.clone(), fs::read(path).unwrap()))
        .collect();
    found.sort();
    found
}

/// What `look` answers. It must leave every file as it was, and make none.
fn look_and_compare(dir: &Dir) -> Result<Look, SystemError> {
    let before = contents(dir);
    let found = look(&dir.file());
    assert!(contents(dir) == before, "look changed a file");
    found
}

const DAMAGE: &str =
    "UPDATE device_index SET device_id=x'01' WHERE device_id=x'02020202020202020202020202020202'";

#[test]
fn a_look_at_a_closed_database_gives_its_version_and_damage() {
    let dir = Dir::new();
    let db = dir.with_devices();
    drop(db);
    let healthy = Look {
        version: 6,
        damaged_ids: 0,
    };
    assert_eq!(look_and_compare(&dir), Ok(healthy));
    // One of the two side files, left behind alone and without rows.
    for name in ["system.db-wal", "system.db-shm"] {
        fs::write(dir.0.join(name), "").unwrap();
        assert_eq!(look_and_compare(&dir), Ok(healthy), "{name}");
        fs::remove_file(dir.0.join(name)).unwrap();
    }
    let db = SystemDb::open(&dir.file()).unwrap();
    damage(&db, DAMAGE);
    drop(db);
    let damaged = Look {
        damaged_ids: 1,
        ..healthy
    };
    assert_eq!(look_and_compare(&dir), Ok(damaged));

    // Every byte that a URI gives a meaning.
    let odd = dir.0.join("a?immutable=0#%41 b");
    fs::create_dir(&odd).unwrap();
    fs::rename(dir.file(), odd.join("system.db")).unwrap();
    assert_eq!(look(&odd.join("system.db")), Ok(damaged));
    // SQLite must not take the first name after two slashes for a host.
    let doubled = format!("/{}", odd.join("system.db").to_str().unwrap());
    assert!(doubled.starts_with("//"));
    assert_eq!(look(Path::new(&doubled)), Ok(damaged));
}

#[test]
fn a_look_beside_a_running_or_killed_writer_reads_the_log_and_changes_nothing() {
    const WRITER: &str = "SYSTEM_LOOK_WRITER";
    if let Ok(path) = std::env::var(WRITER) {
        let dir = PathBuf::from(path);
        let db = SystemDb::open(&dir.join("system.db")).unwrap();
        damage(&db, DAMAGE);
        println!("ready");
        // Until the parent kills it.
        loop {
            std::thread::park();
        }
    }
    let dir = Dir::new();
    drop(dir.with_devices());
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "system::tests::a_look_beside_a_running_or_killed_writer_reads_the_log_and_changes_nothing",
            "--exact",
            "--nocapture",
        ])
        .env(WRITER, &dir.0)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let output = std::io::BufReader::new(child.stdout.take().unwrap());
    let ready = std::io::BufRead::lines(output).any(|line| line.unwrap().ends_with("ready"));
    let running = ready.then(|| look_and_compare(&dir));
    child.kill().unwrap();
    child.wait().unwrap();
    let damaged = Look {
        version: 6,
        damaged_ids: 1,
    };
    assert_eq!(running, Some(Ok(damaged)));
    assert!(log_length(&dir) > 0);
    assert_eq!(look_and_compare(&dir), Ok(damaged), "killed");

    // The damage stands in the log only, so the database alone would look healthy.
    fs::remove_file(dir.0.join("system.db-shm")).unwrap();
    let code = ffi::SQLITE_CANTOPEN;
    assert_eq!(
        look_and_compare(&dir),
        Err(Error::Sqlite { code }.into()),
        "a log without its index"
    );
}

#[test]
fn a_look_while_the_vault_starts_looks_again() {
    let dir = Dir::new();
    drop(dir.with_devices());
    let mut started = None;
    let found = look_in_steps(&dir.file(), &mut || {
        started.get_or_insert_with(|| {
            let db = SystemDb::open(&dir.file()).unwrap();
            damage(&db, DAMAGE);
            db
        });
    });
    assert_eq!(found.map(|look| look.damaged_ids), Ok(1));
    drop(started);

    // Another database at each try: no answer is better than one of two moments.
    let mut length = 200;
    let found = look_in_steps(&dir.file(), &mut || {
        length += 1;
        fs::write(dir.file(), vec![0; length]).unwrap();
    });
    let code = ffi::SQLITE_BUSY;
    assert_eq!(found, Err(Error::Sqlite { code }.into()));
}

/// A read beside the log is of one moment by itself, so a busy vault does not make it "busy".
#[test]
fn a_look_while_the_vault_commits_answers_at_the_first_try() {
    let dir = Dir::new();
    let db = dir.with_devices();
    let mut tries = 0;
    let found = look_in_steps(&dir.file(), &mut || {
        tries += 1;
        let before = log_length(&dir);
        damage(&db, DAMAGE);
        assert!(log_length(&dir) > before, "the files changed");
    });
    let healthy = Look {
        version: 6,
        damaged_ids: 0,
    };
    assert_eq!((found, tries), (Ok(healthy), 1));
}

#[test]
fn a_look_at_what_is_no_whole_system_database_says_why() {
    let none = Err(Error::NoDatabase.into());
    let dir = Dir::new();
    assert_eq!(look_and_compare(&dir), none, "missing");
    for length in [0, 1, 99] {
        fs::write(dir.file(), vec![0; length]).unwrap();
        assert_eq!(look_and_compare(&dir), none, "{length} bytes");
    }
    let code = ffi::SQLITE_NOTADB;
    for length in [100, 5000] {
        fs::write(dir.file(), vec![7; length]).unwrap();
        assert_eq!(look_and_compare(&dir), Err(Error::Sqlite { code }.into()));
    }
    assert_eq!(
        look(Path::new("system.db")),
        Err(Error::Path.into()),
        "a relative path"
    );
    assert_eq!(
        look(&dir.file().join("below")),
        Err(Error::Io(std::io::ErrorKind::NotADirectory).into()),
        "a file that cannot be looked up is not a missing one"
    );

    let cases = [
        ("CREATE TABLE other(a)", SystemError::OtherDatabase),
        (
            "CREATE TABLE migration(db, version); INSERT INTO migration VALUES('auth', 1)",
            SystemError::OtherDatabase,
        ),
        (
            "CREATE TABLE migration(db, version); INSERT INTO migration VALUES('system', 1), ('system', 2), ('system', 3), ('system', 4), ('system', 5), ('system', 6), ('system', 7)",
            Error::DatabaseNewer.into(),
        ),
        (
            "CREATE TABLE migration(db, version); INSERT INTO migration VALUES('system', 2)",
            Error::MigrationLog.into(),
        ),
        (
            "CREATE TABLE migration(db, version); INSERT INTO migration VALUES('system', 1), ('system', 3)",
            Error::MigrationLog.into(),
        ),
        (
            "CREATE TABLE migration(db, version); INSERT INTO migration VALUES('system', 0), ('system', 2)",
            Error::MigrationLog.into(),
        ),
        (
            "CREATE TABLE migration(db, version); INSERT INTO migration VALUES('system', 1), ('system', 3), ('system', 3)",
            Error::MigrationLog.into(),
        ),
        (
            "CREATE TABLE migration(db, version); INSERT INTO migration VALUES('system', 1), ('system', 1.5), ('system', 3)",
            Error::MigrationLog.into(),
        ),
    ];
    for (sql, expected) in cases {
        let dir = Dir::new();
        let conn = crate::create_database(&dir.file()).unwrap();
        conn.execute_batch(sql).unwrap();
        drop(conn);
        assert_eq!(look_and_compare(&dir), Err(expected), "{sql}");
    }
}

#[test]
fn a_database_whose_creation_was_killed_holds_nothing_until_the_commit() {
    const CREATOR: &str = "SYSTEM_LOOK_CREATOR";
    if let Ok(value) = std::env::var(CREATOR) {
        let (step, dir) = value.split_once(':').unwrap();
        let mut left: usize = step.parse().unwrap();
        let conn = crate::create_database(&PathBuf::from(dir).join("system.db")).unwrap();
        crate::migrate::migrate_in_steps(&conn, DB, 5, &MIGRATIONS, &mut || {
            if left == 0 {
                std::process::abort();
            }
            left -= 1;
        })
        .unwrap();
        return;
    }
    // For each version: before the transaction, after its SQL, after its row in the log, after the commit.
    for step in 0..24 {
        let dir = Dir::new();
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "system::tests::a_database_whose_creation_was_killed_holds_nothing_until_the_commit",
                "--exact",
            ])
            .env(CREATOR, format!("{step}:{}", dir.0.to_str().unwrap()))
            .output()
            .unwrap();
        assert_eq!(child.status.signal(), Some(6), "{child:?}");
        let made = |version| {
            Ok(Look {
                version,
                damaged_ids: 0,
            })
        };
        let expected = match step {
            0..3 => Err(Error::NoDatabase.into()),
            3..7 => made(1),
            7..11 => made(2),
            11..15 => made(3),
            15..19 => made(4),
            19..23 => made(5),
            _ => made(6),
        };
        assert_eq!(look_and_compare(&dir), expected, "step {step}");
    }
}

/// Every table with its text and its rows, but for `migration`, whose rows a migration adds to.
type Tables = Vec<(String, String, Vec<Vec<Value>>)>;

fn tables(conn: &Connection) -> Tables {
    let mut found = Vec::new();
    let mut statement = conn
        .prepare("SELECT name, sql FROM sqlite_schema WHERE type='table' AND name<>'migration' ORDER BY name")
        .unwrap();
    let mut names = statement.query([]).unwrap();
    while let Some(row) = names.next().unwrap() {
        let (name, sql): (String, String) = row.try_into().unwrap();
        found.push((name.clone(), sql, table(conn, &name)));
    }
    found
}

fn table(conn: &Connection, name: &str) -> Vec<Vec<Value>> {
    let mut statement = conn
        .prepare(&format!("SELECT * FROM {name} ORDER BY 1, 2"))
        .unwrap();
    let columns = statement.column_count();
    statement
        .query_map([], |row| (0..columns).map(|i| row.get(i)).collect())
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// A closed file of version 3 with a row or more in every table, and what is in it.
fn version_3_with_rows(dir: &Dir) -> Tables {
    let db = dir.with_devices_in(&MIGRATIONS[..3]);
    // Writes an entry of the audit log too.
    assert_eq!(revoke(&db, BENS), Revoked::Now);
    let conn = lock(&db.writer);
    conn.execute_batch(
        "INSERT INTO account VALUES(x'c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3','cara','member','invited',1,1,NULL,1);
         INSERT INTO domain VALUES(1,'example.org','active','');
         INSERT INTO address SELECT zeroblob(32),1,uuid,'alias','active',NULL FROM account WHERE login='ben';
         INSERT INTO intent VALUES(1,'aliasKill',zeroblob(16),zeroblob(32),'pending');
         INSERT INTO submission_key VALUES(1,x'01');
         INSERT INTO install VALUES(zeroblob(16),'home',zeroblob(32),'tailnet',1);
         INSERT INTO invite SELECT uuid,zeroblob(32),NULL,9,NULL,NULL FROM account WHERE login='cara';
         INSERT INTO invite SELECT uuid,randomblob(32),NULL,9,8,randomblob(32) FROM account WHERE login='ben';",
    )
    .unwrap();
    let found = tables(&conn);
    let counts: Vec<_> = found
        .iter()
        .map(|(name, _, rows)| (name.as_str(), rows.len()))
        .collect();
    let expected = [
        ("account", 3),
        ("address", 1),
        ("audit", 1),
        ("device_index", 3),
        ("domain", 1),
        ("install", 1),
        ("intent", 1),
        ("invite", 2),
        ("submission_key", 1),
    ];
    assert_eq!(counts, expected);
    found
}

/// Checks that a file has the old rows, the empty new tables and nothing else, and gives its log.
fn check_new_tables(conn: &Connection, before: &Tables, added: &[&str]) -> Vec<Vec<Value>> {
    let mut after = tables(conn);
    for new in added {
        let at = after.iter().position(|(name, ..)| name == new).unwrap();
        assert_eq!(after.remove(at).2.len(), 0, "{new}");
    }
    let log = table(conn, "migration");
    let mut expected = before.clone();
    if log.len() == 6 {
        let (_, sql, rows) = expected
            .iter_mut()
            .find(|(name, ..)| name == "device_index")
            .unwrap();
        assert_eq!(sql.pop(), Some(')'));
        sql.push_str(
            ", recovery_completed INTEGER NOT NULL DEFAULT 0 CHECK(recovery_completed IN (0,1)))",
        );
        for row in rows {
            row.push(Value::Integer(0));
        }
    }
    assert!(after == expected, "a row or a table changed");
    log
}

const NEW_TABLES: [&str; 2] = ["outbound_store", "directory"];

/// Every row of `sqlite_schema` that has a text: tables and indexes.
fn schema(conn: &Connection) -> Vec<(String, String)> {
    conn.prepare("SELECT name, sql FROM sqlite_schema WHERE sql IS NOT NULL ORDER BY name")
        .unwrap()
        .query_map([], |row| row.try_into())
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn log_row(version: i64, applied: i64) -> Vec<Value> {
    vec![
        Value::Text(DB.into()),
        Value::Integer(version),
        Value::Integer(applied),
    ]
}

#[test]
fn a_version_3_file_with_rows_migrates_and_keeps_them() {
    let dir = Dir::new();
    let before = version_3_with_rows(&dir);
    let bytes = fs::read(dir.file()).unwrap();
    let refused = SystemDb::open(&dir.file()).err();
    assert_eq!(refused, Some(SystemError::NotMigrated));
    assert!(fs::read(dir.file()).unwrap() == bytes);

    let conn = crate::open_database(&dir.file()).unwrap();
    // The time of the second run is another one, and is written nowhere.
    for now in [6, 7] {
        migrate_system(&conn, now).unwrap();
        let log = check_new_tables(&conn, &before, &NEW_TABLES);
        let expected = [
            log_row(1, 5),
            log_row(2, 5),
            log_row(3, 5),
            log_row(4, 6),
            log_row(5, 6),
            log_row(6, 6),
        ];
        assert_eq!(log, expected);
    }
    // Every table and index is that of the contract, run as it stands.
    let contract = Connection::open_in_memory().unwrap();
    contract
        .execute_batch(include_str!("../../../../spec/system.sql"))
        .unwrap();
    assert_eq!(schema(&conn), schema(&contract));
    drop(conn);

    let db = SystemDb::open(&dir.file()).unwrap();
    check_new_tables(&lock(&db.writer), &before, &NEW_TABLES);
    assert!(matches!(db.check_chain(), Ok(Chain::Whole(_))));
    assert_eq!(revoke(&db, ANNAS), Revoked::Now);
}

/// Stops a process inside the migration from version 3. As above, this is no power cut.
#[test]
fn a_crash_while_migrating_to_version_4_leaves_version_3_or_4_whole() {
    const MIGRATOR: &str = "SYSTEM_MIGRATE_TO_4";
    if let Ok(value) = std::env::var(MIGRATOR) {
        let (step, dir) = value.split_once(':').unwrap();
        let mut left: usize = step.parse().unwrap();
        let conn = crate::open_database(&PathBuf::from(dir).join("system.db")).unwrap();
        crate::migrate::migrate_in_steps(&conn, DB, 6, &MIGRATIONS[..4], &mut || {
            if left == 0 {
                std::process::abort();
            }
            left -= 1;
        })
        .unwrap();
        return;
    }
    // Before the transaction, after its SQL, after its row in the log, after the commit; the last child ends.
    for (step, migrated) in [false, false, false, true, true].into_iter().enumerate() {
        let dir = Dir::new();
        let before = version_3_with_rows(&dir);
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "system::tests::a_crash_while_migrating_to_version_4_leaves_version_3_or_4_whole",
                "--exact",
            ])
            .env(MIGRATOR, format!("{step}:{}", dir.0.to_str().unwrap()))
            .output()
            .unwrap();
        if step == 4 {
            assert!(child.status.success(), "{child:?}");
        } else {
            assert_eq!(child.status.signal(), Some(6), "{child:?}");
        }

        // Version 4 is not the newest one, so `open` takes neither.
        let opened = SystemDb::open(&dir.file()).err();
        assert_eq!(opened, Some(SystemError::NotMigrated), "step {step}");
        let conn = crate::open_database(&dir.file()).unwrap();
        let old = [log_row(1, 5), log_row(2, 5), log_row(3, 5)];
        if migrated {
            let log = check_new_tables(&conn, &before, &["outbound_store"]);
            assert_eq!(log.len(), 4, "step {step}");
        } else {
            assert!(tables(&conn) == before, "step {step}");
            assert_eq!(table(&conn, "migration"), old, "step {step}");
        }
        // The next run finishes, and a further one changes nothing.
        let time = if migrated { 6 } else { 7 };
        for now in [7, 8] {
            migrate_system(&conn, now).unwrap();
            let log = check_new_tables(&conn, &before, &NEW_TABLES);
            assert_eq!(log[..3], old, "step {step}");
            assert_eq!(
                log[3..],
                [log_row(4, time), log_row(5, 7), log_row(6, 7)],
                "step {step}"
            );
        }
        drop(conn);
        SystemDb::open(&dir.file()).unwrap();
    }
}

/// SCR-096, test 1, the half of the table.
#[test]
fn the_table_of_the_edges_store_refuses_what_it_should() {
    let dir = Dir::new();
    let db = SystemDb::create(&dir.file(), 5).unwrap();
    let conn = lock(&db.writer);
    let (check, null) = (ffi::SQLITE_CONSTRAINT_CHECK, ffi::SQLITE_CONSTRAINT_NOTNULL);
    for (sql, code) in [
        ("VALUES(1,zeroblob(15),0,0)", check),
        ("VALUES(1,zeroblob(17),0,0)", check),
        ("VALUES(1,zeroblob(16),-1,0)", check),
        ("VALUES(1,zeroblob(16),0,-1)", check),
        ("VALUES(1,zeroblob(16),0,2)", check),
        ("VALUES(1,NULL,0,0)", null),
        ("VALUES(1,zeroblob(16),NULL,0)", null),
        ("VALUES(1,zeroblob(16),0,NULL)", null),
        // No column has a default.
        ("(seq,store,accepted) VALUES(1,zeroblob(16),0)", null),
        ("(seq,store,went_back) VALUES(1,zeroblob(16),0)", null),
        ("(seq,accepted,went_back) VALUES(1,0,0)", null),
    ] {
        let sql = format!("INSERT INTO outbound_store {sql}");
        let error = conn.execute(&sql, []).unwrap_err();
        let refused = error.sqlite_error().map(|error| error.extended_code.get());
        assert_eq!(refused, Some(code), "{sql}");
    }
    assert_eq!(table(&conn, "outbound_store").len(), 0);

    // Taken, though the vault must never do it: a second row, which gets a number when it names none, and a
    // text of 16 characters, since the table is not STRICT. So its writer changes the one row in place and
    // binds typed values only.
    conn.execute_batch(
        "INSERT INTO outbound_store VALUES(1,zeroblob(16),0,0);
         INSERT INTO outbound_store(store,accepted,went_back) VALUES(x'000102030405060708090a0b0c0d0e0f',9007199254740991,1);
         INSERT INTO outbound_store VALUES(3,'sixteen letters!',1,0);",
    )
    .unwrap();
    drop(conn);
    drop(db);
    let db = SystemDb::open(&dir.file()).unwrap();
    let row = |seq, store, accepted, went_back| {
        vec![
            Value::Integer(seq),
            store,
            Value::Integer(accepted),
            Value::Integer(went_back),
        ]
    };
    let expected = [
        row(1, Value::Blob(vec![0; 16]), 0, 0),
        row(2, Value::Blob((0..16).collect()), 9_007_199_254_740_991, 1),
        row(3, Value::Text("sixteen letters!".into()), 1, 0),
    ];
    assert_eq!(table(&lock(&db.reader), "outbound_store"), expected);
}

/// A closed file of version 4 with a row or more in every table, and what is in it.
fn version_4_with_rows(dir: &Dir) -> Tables {
    version_3_with_rows(dir);
    let conn = crate::open_database(&dir.file()).unwrap();
    crate::migrate(&conn, DB, 5, &MIGRATIONS[..4]).unwrap();
    conn.execute_batch(
        "INSERT INTO outbound_store VALUES(1,zeroblob(16),3,0);
         INSERT INTO address SELECT randomblob(32),1,uuid,'primary','active',NULL FROM account WHERE login='ben';",
    )
    .unwrap();
    tables(&conn)
}

#[test]
fn a_version_4_file_with_rows_migrates_and_keeps_them() {
    let dir = Dir::new();
    let before = version_4_with_rows(&dir);
    let refused = SystemDb::open(&dir.file()).err();
    assert_eq!(refused, Some(SystemError::NotMigrated));
    let conn = crate::open_database(&dir.file()).unwrap();
    for now in [6, 7] {
        migrate_system(&conn, now).unwrap();
        let log = check_new_tables(&conn, &before, &["directory"]);
        assert_eq!(log[4..], [log_row(5, 6), log_row(6, 6)]);
    }
    drop(conn);
    SystemDb::open(&dir.file()).unwrap();
}

#[test]
fn a_file_with_two_primary_addresses_of_one_account_stays_at_version_4() {
    let dir = Dir::new();
    version_4_with_rows(&dir);
    let conn = crate::open_database(&dir.file()).unwrap();
    conn.execute_batch(
        "INSERT INTO address SELECT randomblob(32),1,uuid,'primary','killed',NULL FROM account WHERE login='ben';",
    )
    .unwrap();
    let before = tables(&conn);
    let schema_before = schema(&conn);
    assert!(migrate_system(&conn, 6).is_err());
    assert_eq!(tables(&conn), before);
    assert_eq!(schema(&conn), schema_before);
    assert_eq!(table(&conn, "migration").len(), 4);
}

/// Stops a process inside the migration from version 4. A stopped process is not a power cut.
#[test]
fn a_crash_while_migrating_to_version_5_leaves_version_4_or_5_whole() {
    const MIGRATOR: &str = "SYSTEM_MIGRATE_TO_5";
    if let Ok(value) = std::env::var(MIGRATOR) {
        let (step, dir) = value.split_once(':').unwrap();
        let mut left: usize = step.parse().unwrap();
        let conn = crate::open_database(&PathBuf::from(dir).join("system.db")).unwrap();
        crate::migrate::migrate_in_steps(&conn, DB, 6, &MIGRATIONS[..5], &mut || {
            if left == 0 {
                std::process::abort();
            }
            left -= 1;
        })
        .unwrap();
        return;
    }
    for (step, migrated) in [false, false, false, true, true].into_iter().enumerate() {
        let dir = Dir::new();
        let before = version_4_with_rows(&dir);
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "system::tests::a_crash_while_migrating_to_version_5_leaves_version_4_or_5_whole",
                "--exact",
            ])
            .env(MIGRATOR, format!("{step}:{}", dir.0.to_str().unwrap()))
            .output()
            .unwrap();
        let signal = (step < 4).then_some(6);
        assert_eq!(child.status.signal(), signal, "{child:?}");
        assert_eq!(child.status.success(), step == 4, "{child:?}");

        let opened = SystemDb::open(&dir.file()).err();
        assert_eq!(opened, Some(SystemError::NotMigrated), "step {step}");
        let conn = crate::open_database(&dir.file()).unwrap();
        if migrated {
            let log = check_new_tables(&conn, &before, &["directory"]);
            assert_eq!(log.len(), 5, "step {step}");
        } else {
            assert!(tables(&conn) == before, "step {step}");
            assert_eq!(table(&conn, "migration").len(), 4, "step {step}");
        }
        migrate_system(&conn, 7).unwrap();
        check_new_tables(&conn, &before, &["directory"]);
    }
}

#[test]
fn a_crash_while_migrating_to_version_6_leaves_version_5_or_6_whole() {
    const MIGRATOR: &str = "SYSTEM_MIGRATE_TO_6";
    if let Ok(value) = std::env::var(MIGRATOR) {
        let (step, dir) = value.split_once(':').unwrap();
        let mut left: usize = step.parse().unwrap();
        let conn = crate::open_database(&PathBuf::from(dir).join("system.db")).unwrap();
        migrate_system_in_steps(&conn, 7, &mut || {
            if left == 0 {
                std::process::abort();
            }
            left -= 1;
        })
        .unwrap();
        return;
    }
    for (step, migrated) in [false, false, false, true, true].into_iter().enumerate() {
        let dir = Dir::new();
        version_4_with_rows(&dir);
        let conn = crate::open_database(&dir.file()).unwrap();
        crate::migrate(&conn, DB, 6, &MIGRATIONS[..5]).unwrap();
        conn.execute("UPDATE device_index SET revoked=1 WHERE rowid=2", [])
            .unwrap();
        let before = tables(&conn);
        let old_log = table(&conn, "migration");
        drop(conn);

        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "system::tests::a_crash_while_migrating_to_version_6_leaves_version_5_or_6_whole",
                "--exact",
            ])
            .env(MIGRATOR, format!("{step}:{}", dir.0.to_str().unwrap()))
            .output()
            .unwrap();
        assert_eq!(child.status.signal(), (step < 4).then_some(6), "{child:?}");
        assert_eq!(child.status.success(), step == 4, "{child:?}");

        let opened = SystemDb::open(&dir.file()).err();
        assert_eq!(opened, (!migrated).then_some(SystemError::NotMigrated));
        let conn = crate::open_database(&dir.file()).unwrap();
        if migrated {
            let log = check_new_tables(&conn, &before, &[]);
            assert_eq!(log[..5], old_log);
            assert_eq!(log[5], log_row(6, 7));
        } else {
            assert_eq!(tables(&conn), before);
            assert_eq!(table(&conn, "migration"), old_log);
        }
        migrate_system(&conn, 8).unwrap();
        let log = check_new_tables(&conn, &before, &[]);
        assert_eq!(log[..5], old_log);
        assert_eq!(log[5], log_row(6, if migrated { 7 } else { 8 }));
        for invalid in ["NULL", "-1", "2", "1.5", "'true'"] {
            assert!(
                conn.execute(
                    &format!("UPDATE device_index SET recovery_completed={invalid}"),
                    [],
                )
                .is_err(),
                "{invalid}"
            );
        }
        check_new_tables(&conn, &before, &[]);
    }
}

#[test]
fn the_directory_and_the_primary_address_refuse_what_they_should() {
    let dir = Dir::new();
    let db = dir.with_devices();
    let conn = lock(&db.writer);
    conn.execute_batch(
        "INSERT INTO domain VALUES(1,'example.org','active','');
         INSERT INTO directory(id, dir_key) VALUES(1,zeroblob(32));
         INSERT INTO address SELECT zeroblob(32),1,uuid,'primary','active',NULL FROM account WHERE login='ben';
         INSERT INTO address SELECT randomblob(32),1,uuid,'alias','active',NULL FROM account WHERE login='ben';",
    )
    .unwrap();
    let started: (i64, String, Vec<u8>) = conn
        .query_row(
            "SELECT last_version, typeof(last_version), signer FROM directory",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(started, (0, "integer".to_owned(), Vec::new()));
    for taken in ["zeroblob(32)", "x''"] {
        conn.execute(&format!("UPDATE directory SET signer={taken}"), [])
            .unwrap();
    }
    for sql in [
        "INSERT INTO directory(id, dir_key) VALUES(2,zeroblob(32))",
        "UPDATE directory SET dir_key=zeroblob(31)",
        "UPDATE directory SET dir_key='abcdefghijklmnopqrstuvwxyz012345'",
        "UPDATE directory SET dir_key=NULL",
        "UPDATE directory SET last_version=-1",
        "UPDATE directory SET last_version=NULL",
        "UPDATE directory SET last_version='x'",
        "UPDATE directory SET last_version=1.5",
        "UPDATE directory SET signer=zeroblob(31)",
        "UPDATE directory SET signer=zeroblob(33)",
        "UPDATE directory SET signer='abcdefghijklmnopqrstuvwxyz012345'",
        "UPDATE directory SET signer=NULL",
        "INSERT INTO address SELECT randomblob(32),1,uuid,'primary','active',NULL FROM account WHERE login='ben'",
    ] {
        let refused = conn.execute(sql, []).unwrap_err().sqlite_error_code();
        let expected = Some(rusqlite::ErrorCode::ConstraintViolation);
        assert_eq!(refused, expected, "{sql}");
    }
    // The id is the rowid: a row made without one is row 1.
    conn.execute_batch(
        "DELETE FROM directory; INSERT INTO directory(dir_key) VALUES(zeroblob(32))",
    )
    .unwrap();
    let id: Option<i64> = conn
        .query_row("SELECT id FROM directory", [], |row| row.get(0))
        .unwrap();
    assert_eq!(id, Some(1));
}
