use super::*;
use crate::{Error, Setting, migrate};

const DB: &str = "system";

fn log(conn: &Connection) -> Vec<(String, i64, i64)> {
    let mut statement = conn.prepare("SELECT * FROM migration").unwrap();
    let rows = statement.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)));
    rows.unwrap().map(Result::unwrap).collect()
}

fn log_row(version: i64) -> (String, i64, i64) {
    (DB.into(), version, 5)
}

#[test]
fn a_new_database_gets_every_migration_and_a_second_run_changes_nothing() {
    let dir = Dir::new();
    let conn = create_database(&dir.file("a.db")).unwrap();
    migrate(&conn, DB, 5, &list(&FILES)).unwrap();
    assert_eq!(tables(&conn), TABLES[3]);
    assert_eq!(log(&conn), [log_row(1), log_row(2), log_row(3)]);

    let before = (content(&conn), conn.total_changes());
    migrate(&conn, DB, 6, &list(&FILES)).unwrap();
    assert_eq!((content(&conn), conn.total_changes()), before);
}

#[test]
fn a_longer_list_adds_only_what_is_new() {
    let dir = Dir::new();
    let conn = create_database(&dir.file("a.db")).unwrap();
    migrate(&conn, DB, 5, &list(&FILES[..1])).unwrap();
    assert_eq!(tables(&conn), TABLES[1]);
    migrate(&conn, DB, 5, &list(&FILES)).unwrap();
    assert_eq!(tables(&conn), TABLES[3]);
}

#[test]
fn the_log_of_another_database_does_not_count() {
    let dir = Dir::new();
    let conn = create_database(&dir.file("a.db")).unwrap();
    conn.execute_batch(MIGRATION_TABLE).unwrap();
    conn.execute_batch("INSERT INTO migration VALUES('other', 1, 0), ('other', 9, 0)")
        .unwrap();
    migrate(&conn, DB, 5, &list(&["CREATE TABLE a(x)"])).unwrap();
    assert_eq!(tables(&conn), ["a", "migration"]);
}

#[test]
fn a_faulty_list_is_refused_before_the_database_is_touched() {
    let dir = Dir::new();
    let conn = create_database(&dir.file("a.db")).unwrap();
    for versions in [&[1, 3][..], &[1, 1], &[1, 2, 2], &[2], &[0, 1], &[2, 1]] {
        let faulty: Vec<_> = versions
            .iter()
            .map(|&version| Migration {
                version,
                sql: FILES[0],
            })
            .collect();
        assert_eq!(migrate(&conn, DB, 5, &faulty), Err(Error::MigrationList));
    }
    let cut_short = list(&["CREATE TABLE a(x);\0CREATE TABLE b(x);"]);
    assert_eq!(migrate(&conn, DB, 5, &cut_short), Err(Error::MigrationList));
    assert_eq!(tables(&conn), TABLES[0]);
}

#[test]
fn a_hole_in_the_log_and_a_newer_database_are_refused() {
    let dir = Dir::new();
    let conn = create_database(&dir.file("a.db")).unwrap();
    conn.execute_batch(MIGRATION_TABLE).unwrap();
    for (versions, refusal) in [
        ("('system', 2, 0)", Error::MigrationLog),
        ("('system', 1, 0), ('system', 3, 0)", Error::MigrationLog),
        ("('system', 0, 0)", Error::MigrationLog),
        ("('system', 'x', 0)", Error::MigrationLog),
        ("('system', 1, 0), ('system', 2, 0)", Error::DatabaseNewer),
    ] {
        conn.execute_batch(&format!(
            "DELETE FROM migration; INSERT INTO migration VALUES {versions}"
        ))
        .unwrap();
        let before = content(&conn);
        assert_eq!(migrate(&conn, DB, 5, &list(&FILES[..1])), Err(refusal));
        assert_eq!(content(&conn), before);
    }
}

/// An SQL error in the first, a middle and the last statement of the first, a middle and the last file.
#[test]
fn a_failure_at_any_statement_leaves_the_version_before() {
    const WRONG: &str = "INSERT INTO nowhere VALUES(1)";
    for broken in 0..FILES.len() {
        let statements: Vec<_> = FILES[broken].trim_end_matches(';').split(';').collect();
        for at in 0..=statements.len() {
            let dir = Dir::new();
            let conn = create_database(&dir.file("a.db")).unwrap();
            let mut faulty = statements.clone();
            faulty.insert(at, WRONG);
            let sql = faulty.join(";");
            let mut files = FILES;
            files[broken] = &sql;

            let version = u32::try_from(broken).unwrap() + 1;
            assert_eq!(
                migrate(&conn, DB, 5, &list(&files)),
                Err(Error::Migration { version, code: 1 })
            );
            assert!(conn.is_autocommit());
            assert_eq!(tables(&conn), TABLES[broken]);
            if broken > 0 {
                assert_eq!(count(&conn, "migration"), i64::from(version) - 1);
            }
            // The mended file goes on from there.
            migrate(&conn, DB, 5, &list(&FILES)).unwrap();
            assert_eq!(tables(&conn), TABLES[3]);
        }
    }
}

#[test]
fn a_first_file_without_the_log_table_is_rolled_back() {
    let dir = Dir::new();
    let conn = create_database(&dir.file("a.db")).unwrap();
    assert_eq!(
        migrate(&conn, DB, 5, &list(&["CREATE TABLE a(x)"])),
        Err(Error::Migration {
            version: 1,
            code: 1
        })
    );
    assert_eq!(tables(&conn), TABLES[0]);
}

#[test]
fn a_failure_at_the_commit_is_rolled_back() {
    let dir = Dir::new();
    let conn = create_database(&dir.file("a.db")).unwrap();
    // The reference is checked at the commit only. 787 is SQLITE_CONSTRAINT_FOREIGNKEY.
    let late = "CREATE TABLE p(x PRIMARY KEY);
                CREATE TABLE q(x REFERENCES p DEFERRABLE INITIALLY DEFERRED);
                INSERT INTO q VALUES(1)";
    assert_eq!(
        migrate(&conn, DB, 5, &list(&[FILES[0], late])),
        Err(Error::Migration {
            version: 2,
            code: 787
        })
    );
    assert!(conn.is_autocommit());
    assert_eq!(tables(&conn), TABLES[1]);
}

#[test]
fn a_full_database_is_rolled_back_and_says_so() {
    let dir = Dir::new();
    let conn = create_database(&dir.file("a.db")).unwrap();
    migrate(&conn, DB, 5, &list(&FILES[..1])).unwrap();
    conn.execute_batch("PRAGMA max_page_count=10").unwrap();
    let large = "CREATE TABLE b(y); INSERT INTO b VALUES(zeroblob(100000))";
    // 13 is SQLITE_FULL.
    assert_eq!(
        migrate(&conn, DB, 5, &list(&[FILES[0], large])),
        Err(Error::Migration {
            version: 2,
            code: 13
        })
    );
    assert_eq!(tables(&conn), TABLES[1]);
}

#[test]
fn a_file_that_ends_its_transaction_is_an_error_and_stops_there() {
    for end in ["COMMIT", "END", "ROLLBACK", "COMMIT; BEGIN"] {
        let dir = Dir::new();
        let conn = create_database(&dir.file("a.db")).unwrap();
        let sql = format!("CREATE TABLE b(y); {end}; CREATE TABLE after(x)");
        assert_eq!(
            migrate(&conn, DB, 5, &list(&[FILES[0], &sql])),
            Err(Error::MigrationEndedTransaction { version: 2 })
        );
        assert!(conn.is_autocommit());
        assert_eq!(count(&conn, "migration"), 1);
        assert!(!tables(&conn).contains(&"after".into()));
    }
}

#[test]
fn a_statement_that_gives_rows_runs_to_its_end() {
    let dir = Dir::new();
    let conn = create_database(&dir.file("a.db")).unwrap();
    let sql =
        "INSERT INTO a VALUES(1),(2),(3) RETURNING x; SELECT x FROM a; DELETE FROM a WHERE x=2";
    migrate(&conn, DB, 5, &list(&[FILES[0], sql])).unwrap();
    assert_eq!(count(&conn, "a"), 2);
}

/// Another connection finishes the work between the first look and the write lock.
#[test]
fn a_migration_that_another_connection_ran_first_does_not_run_twice() {
    let dir = Dir::new();
    let path = dir.file("a.db");
    let conn = create_database(&path).unwrap();
    let mut steps = 0;
    let mut faster = || {
        steps += 1;
        migrate(&open_database(&path).unwrap(), DB, 5, &list(&FILES)).unwrap();
    };
    crate::migrate::migrate_in_steps(&conn, DB, 6, &list(&FILES), &mut faster).unwrap();
    assert_eq!(steps, 1);
    assert_eq!(log(&conn), [log_row(1), log_row(2), log_row(3)]);
}

/// The file writes nothing, so only the start of the transaction can have taken the write lock.
#[test]
fn a_migration_holds_the_write_lock_from_its_start() {
    let dir = Dir::new();
    let path = dir.file("a.db");
    let conn = create_database(&path).unwrap();
    migrate(&conn, DB, 5, &list(&FILES[..1])).unwrap();
    let other = open_database(&path).unwrap();
    other.busy_timeout(std::time::Duration::ZERO).unwrap();

    let mut could_write = Vec::new();
    let mut step = || could_write.push(other.execute_batch("BEGIN IMMEDIATE; ROLLBACK").is_ok());
    let files = list(&[FILES[0], "SELECT count(*) FROM a"]);
    crate::migrate::migrate_in_steps(&conn, DB, 5, &files, &mut step).unwrap();
    // Before the transaction, after the SQL, after the row, after the commit.
    assert_eq!(could_write, [true, false, false, true]);
}

#[test]
fn a_migration_that_changes_a_setting_is_told_whether_it_fails_or_not() {
    let changed = "PRAGMA secure_delete=OFF; INSERT INTO a VALUES(1)";
    let failing = format!("{changed}; INSERT INTO nowhere VALUES(1)");
    for (sql, rows) in [(changed, 1), (&failing, 0)] {
        let dir = Dir::new();
        let conn = create_database(&dir.file("a.db")).unwrap();
        assert_eq!(
            migrate(&conn, DB, 5, &list(&[FILES[0], sql])),
            Err(Error::Setting(Setting::SecureDelete))
        );
        assert_eq!(count(&conn, "a"), rows);
        super::open::assert_five(&conn);
        // Also when there is nothing left to do, and when the list is refused.
        for files in [&FILES[..1], &["\0"]] {
            conn.execute_batch("PRAGMA secure_delete=OFF").unwrap();
            conn.execute_batch("DELETE FROM migration WHERE version=2")
                .unwrap();
            assert_eq!(
                migrate(&conn, DB, 5, &list(files)),
                Err(Error::Setting(Setting::SecureDelete))
            );
            super::open::assert_five(&conn);
        }
    }
}

#[test]
fn an_ended_transaction_is_told_before_a_changed_setting() {
    let dir = Dir::new();
    let conn = create_database(&dir.file("a.db")).unwrap();
    assert_eq!(
        migrate(
            &conn,
            DB,
            5,
            &list(&[FILES[0], "PRAGMA secure_delete=OFF; COMMIT"])
        ),
        Err(Error::MigrationEndedTransaction { version: 2 })
    );
    super::open::assert_five(&conn);
}

/// A database in memory refuses WAL, so the settings cannot be put back.
#[test]
fn an_ended_transaction_is_told_also_when_the_settings_cannot_be_put_back() {
    let conn = Connection::open_in_memory().unwrap();
    assert_eq!(
        migrate(&conn, DB, 5, &list(&["CREATE TABLE a(x); COMMIT"])),
        Err(Error::MigrationEndedTransaction { version: 1 })
    );
    // The reason why it must be told: the database is between two versions.
    assert_eq!(tables(&conn), ["a"]);
}

/// `SQLite` does not set `synchronous` inside a transaction, here one of the caller. 1 is `SQLITE_ERROR`.
#[test]
fn a_changed_setting_that_cannot_be_put_back_gives_the_failure_of_that() {
    let dir = Dir::new();
    let conn = create_database(&dir.file("a.db")).unwrap();
    conn.execute_batch("PRAGMA secure_delete=OFF; BEGIN")
        .unwrap();
    assert_eq!(
        migrate(&conn, DB, 5, &list(&FILES)),
        Err(Error::Sqlite { code: 1 })
    );
}
