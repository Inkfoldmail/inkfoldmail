//! Version 1, which `open` refuses, and its way to version 2.

use super::*;

fn dump(conn: &Connection, table: &str) -> Vec<Vec<Value>> {
    let mut statement = conn
        .prepare(&format!("SELECT * FROM {table} ORDER BY 1"))
        .unwrap();
    let columns = statement.column_count();
    statement
        .query_map([], |row| (0..columns).map(|i| row.get(i)).collect())
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

#[test]
fn an_older_file_is_refused_and_none_of_its_bytes_change() {
    let dir = Dir::new();
    drop(dir.with_devices_in(&MIGRATIONS[..1]));
    let before = fs::read(dir.file()).unwrap();
    for _ in 0..2 {
        let refused = SystemDb::open(&dir.file()).err();
        assert_eq!(refused, Some(SystemError::NotMigrated));
        assert!(fs::read(dir.file()).unwrap() == before);
    }
    assert_eq!(look(&dir.file()).unwrap().version, 1);
}

/// The log of a vault that was killed stays a log, and its rows are not lost.
#[test]
fn an_older_file_with_a_log_is_refused_and_the_log_stays() {
    let dir = Dir::new();
    let db = dir.with_devices_in(&MIGRATIONS[..1]);
    let killed = Dir::new();
    for end in ["", "-wal"] {
        let name = format!("system.db{end}");
        fs::copy(dir.0.join(&name), killed.0.join(&name)).unwrap();
    }
    drop(db);
    let (before, log) = (fs::read(killed.file()).unwrap(), log_length(&killed));
    assert!(log > 0);
    let refused = SystemDb::open(&killed.file()).err();
    assert_eq!(refused, Some(SystemError::NotMigrated));
    assert!(fs::read(killed.file()).unwrap() == before);
    assert_eq!(log_length(&killed), log);

    let conn = crate::open_database(&killed.file()).unwrap();
    assert_eq!(dump(&conn, "device_index").len(), 3);
}

/// As above for a newer version, a log of versions with a hole, and the database of another program.
#[test]
fn any_refused_file_keeps_its_bytes_and_those_of_its_log() {
    for (sql, expected) in [
        (
            "INSERT INTO migration VALUES('system',7,5)",
            Error::DatabaseNewer,
        ),
        ("DELETE FROM migration WHERE version=1", Error::MigrationLog),
        ("UPDATE migration SET db='auth'", Error::NoDatabase),
    ] {
        let dir = Dir::new();
        let db = dir.with_devices();
        damage(&db, sql);
        let killed = Dir::new();
        for end in ["", "-wal"] {
            let name = format!("system.db{end}");
            fs::copy(dir.0.join(&name), killed.0.join(&name)).unwrap();
        }
        let before = contents(&killed);
        assert!(log_length(&killed) > 0);
        for _ in 0..2 {
            let refused = SystemDb::open(&killed.file()).err();
            assert_eq!(refused, Some(SystemError::Database(expected)));
            let mut after = contents(&killed);
            // The index of the log is made anew from it.
            after.retain(|(path, _)| !path.ends_with("system.db-shm"));
            assert!(after == before, "{sql}");
        }
    }
}

#[test]
fn an_accepted_file_is_closed_without_a_log() {
    let dir = Dir::new();
    drop(dir.with_devices());
    let db = SystemDb::open(&dir.file()).unwrap();
    assert_eq!(revoke(&db, ANNAS), Revoked::Now);
    assert!(log_length(&dir) > 0);
    drop(db);
    assert_eq!(log_length(&dir), 0);
}

#[test]
fn migrating_an_older_file_keeps_every_row_and_running_it_again_changes_nothing() {
    let dir = Dir::new();
    let db = dir.with_devices_in(&MIGRATIONS[..1]);
    damage(&db, "UPDATE device_index SET revoked=1 WHERE rowid=2");
    let mut before = rows(&db);
    for row in &mut before {
        if row.len() == 4 {
            row.push(Value::Integer(0));
        }
    }
    drop(db);

    let conn = crate::open_database(&dir.file()).unwrap();
    migrate_system(&conn, 6).unwrap();
    let log = dump(&conn, "migration");
    assert_eq!(log.len(), 6);
    assert_eq!(log[1][1..], [Value::Integer(2), Value::Integer(6)]);
    assert_eq!(log[2][1..], [Value::Integer(3), Value::Integer(6)]);
    assert_eq!(log[3][1..], [Value::Integer(4), Value::Integer(6)]);
    assert_eq!(log[4][1..], [Value::Integer(5), Value::Integer(6)]);
    assert_eq!(log[5][1..], [Value::Integer(6), Value::Integer(6)]);
    for table in ["domain", "address", "intent", "audit", "submission_key"] {
        assert!(dump(&conn, table).is_empty(), "{table}");
    }
    migrate_system(&conn, 7).unwrap();
    assert_eq!(dump(&conn, "migration"), log);
    drop(conn);

    let db = SystemDb::open(&dir.file()).unwrap();
    assert_eq!(rows(&db), before);
    assert_eq!(revoke(&db, ANNAS), Revoked::Now);
}

/// SCR-072, change 1: what the tables of version 2 refuse.
#[test]
fn the_new_tables_refuse_what_they_should() {
    let dir = Dir::new();
    let db = dir.with_devices();
    let conn = lock(&db.writer);
    conn.execute_batch("INSERT INTO domain VALUES(1,'example.org','active','')")
        .unwrap();
    for sql in [
        "INSERT INTO domain VALUES(2,'example.org','active','')",
        "INSERT INTO domain VALUES(2,'example.net','gone','')",
        "INSERT INTO domain VALUES(2,'example.net','active',NULL)",
        "INSERT INTO address VALUES(zeroblob(32),1,zeroblob(16),'alias','active',NULL)",
        "INSERT INTO address SELECT zeroblob(32),2,uuid,'alias','active',NULL FROM account LIMIT 1",
        "INSERT INTO address SELECT zeroblob(32),1,uuid,'other','active',NULL FROM account LIMIT 1",
        "INSERT INTO address SELECT zeroblob(32),1,uuid,'alias','gone',NULL FROM account LIMIT 1",
        "INSERT INTO intent VALUES(1,'aliasKill',zeroblob(16),x'','done')",
        "INSERT INTO intent VALUES(1,NULL,zeroblob(16),x'','pending')",
        "INSERT INTO audit VALUES(1,NULL,NULL,'x',NULL,x'',x'')",
        "INSERT INTO submission_key VALUES(1,NULL)",
    ] {
        let refused = conn.execute(sql, []).unwrap_err().sqlite_error_code();
        let expected = Some(rusqlite::ErrorCode::ConstraintViolation);
        assert_eq!(refused, expected, "{sql}");
    }
}
