//! The version of an account database, in `user_version`.

use std::path::Path;

use super::*;
use crate::migrate::migrate_account_in_steps;
use crate::{Error, Setting, account_version, migrate_account};

/// Entry 1 is what *create* of the store runs. Every later one has three statements.
pub(super) const FILES: [&str; 4] = [
    "CREATE TABLE a(x INTEGER PRIMARY KEY)",
    "CREATE TABLE b(y TEXT); INSERT INTO b VALUES('one'),('two'); INSERT INTO a VALUES(7)",
    "ALTER TABLE b ADD COLUMN z INTEGER; UPDATE b SET z=1; CREATE TABLE c(w BLOB)",
    "INSERT INTO c VALUES(x'00'); DROP TABLE a; CREATE TABLE d(v)",
];

/// The tables at each version, from 1.
pub(super) const TABLES: [&[&str]; 4] = [&["a"], &["a", "b"], &["a", "b", "c"], &["b", "c", "d"]];

/// A database as *create* leaves it. The row is one that running entry 1 again could not make.
pub(super) fn at_version_1(path: &Path) -> Connection {
    let conn = create_database(path).unwrap();
    conn.execute_batch(&format!(
        "BEGIN; {}; INSERT INTO a VALUES(1); PRAGMA user_version=1; COMMIT",
        FILES[0]
    ))
    .unwrap();
    conn
}

fn number(conn: &Connection) -> i64 {
    conn.pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap()
}

#[test]
fn an_account_gets_every_later_migration_and_a_second_run_changes_nothing() {
    let dir = Dir::new();
    let conn = at_version_1(&dir.file("a.db"));
    assert_eq!(account_version(&conn), Ok(1));
    // A longer list adds only what is new.
    migrate_account(&conn, &list(&FILES[..2])).unwrap();
    assert_eq!(account_version(&conn), Ok(2));
    assert_eq!(tables(&conn), TABLES[1]);
    migrate_account(&conn, &list(&FILES)).unwrap();
    assert_eq!(account_version(&conn), Ok(4));
    assert_eq!(tables(&conn), TABLES[3]);

    let before = (content(&conn), conn.total_changes());
    migrate_account(&conn, &list(&FILES)).unwrap();
    assert_eq!((content(&conn), conn.total_changes()), before);
}

#[test]
fn entry_1_is_never_run() {
    let dir = Dir::new();
    let conn = at_version_1(&dir.file("a.db"));
    migrate_account(&conn, &list(&["this is no SQL", FILES[1]])).unwrap();
    assert_eq!(account_version(&conn), Ok(2));

    let empty = create_database(&dir.file("empty.db")).unwrap();
    assert_eq!(
        migrate_account(&empty, &list(&FILES)),
        Err(Error::NotCreated)
    );
    assert_eq!(tables(&empty), [""; 0]);
}

#[test]
fn a_database_without_a_version_or_with_a_newer_one_is_refused_and_not_changed() {
    let dir = Dir::new();
    let conn = create_database(&dir.file("a.db")).unwrap();
    for (sql, version, refusal) in [
        ("", Err(Error::NotCreated), Error::NotCreated),
        (
            "PRAGMA user_version=-1",
            Err(Error::AccountVersion),
            Error::AccountVersion,
        ),
        (
            "PRAGMA user_version=0; CREATE TABLE a(x)",
            Err(Error::AccountVersion),
            Error::AccountVersion,
        ),
        (
            "PRAGMA user_version=-1",
            Err(Error::AccountVersion),
            Error::AccountVersion,
        ),
        (
            "PRAGMA user_version=-2147483648",
            Err(Error::AccountVersion),
            Error::AccountVersion,
        ),
        ("PRAGMA user_version=5", Ok(5), Error::DatabaseNewer),
        (
            "PRAGMA user_version=2147483647",
            Ok(2_147_483_647),
            Error::DatabaseNewer,
        ),
    ] {
        conn.execute_batch(sql).unwrap();
        let before = (number(&conn), content(&conn), conn.total_changes());
        assert_eq!(account_version(&conn), version, "{sql}");
        assert_eq!(migrate_account(&conn, &list(&FILES)), Err(refusal), "{sql}");
        let after = (number(&conn), content(&conn), conn.total_changes());
        assert_eq!(after, before, "{sql}");
    }
    // An empty list knows no version at all.
    conn.execute_batch("PRAGMA user_version=1").unwrap();
    assert_eq!(migrate_account(&conn, &[]), Err(Error::DatabaseNewer));
}

#[test]
fn a_version_without_any_table_is_refused() {
    let dir = Dir::new();
    let conn = create_database(&dir.file("a.db")).unwrap();
    for version in [1, 4, 5] {
        conn.execute_batch(&format!("PRAGMA user_version={version}"))
            .unwrap();
        assert_eq!(account_version(&conn), Err(Error::AccountVersion));
        assert_eq!(
            migrate_account(&conn, &list(&FILES)),
            Err(Error::AccountVersion)
        );
        assert_eq!(number(&conn), version);
        assert_eq!(tables(&conn), [""; 0]);
    }
}

/// The number and the tables are read at one moment, so a *create* that commits meanwhile is never damage.
#[test]
fn an_account_that_is_being_created_is_unfinished_or_whole() {
    for _ in 0..50 {
        let dir = Dir::new();
        let path = dir.file("a.db");
        let creator = create_database(&path).unwrap();
        let reader = open_database(&path).unwrap();
        std::thread::scope(|scope| {
            let creating = scope.spawn(move || {
                creator
                    .execute_batch("BEGIN; CREATE TABLE a(x); PRAGMA user_version=1; COMMIT")
                    .unwrap();
            });
            while !creating.is_finished() {
                let seen = account_version(&reader);
                assert!(matches!(seen, Err(Error::NotCreated) | Ok(1)), "{seen:?}");
            }
        });
        assert_eq!(account_version(&reader), Ok(1));
    }
}

#[test]
fn a_faulty_list_is_refused_before_the_account_is_touched() {
    let dir = Dir::new();
    let conn = at_version_1(&dir.file("a.db"));
    for versions in [&[1, 3][..], &[1, 1], &[1, 2, 2], &[2], &[0, 1], &[2, 1]] {
        let faulty: Vec<_> = versions
            .iter()
            .map(|&version| Migration {
                version,
                sql: FILES[1],
            })
            .collect();
        assert_eq!(migrate_account(&conn, &faulty), Err(Error::MigrationList));
    }
    let cut_short = list(&[FILES[0], "CREATE TABLE b(x);\0CREATE TABLE c(x);"]);
    assert_eq!(
        migrate_account(&conn, &cut_short),
        Err(Error::MigrationList)
    );
    assert_eq!(account_version(&conn), Ok(1));
    assert_eq!(tables(&conn), TABLES[0]);
}

/// An SQL error before each statement and after the last, in every file that is run.
#[test]
fn a_failure_at_any_statement_leaves_the_account_at_the_version_before() {
    for broken in 1..FILES.len() {
        let statements: Vec<_> = FILES[broken].split(';').collect();
        for at in 0..=statements.len() {
            let dir = Dir::new();
            let conn = at_version_1(&dir.file("a.db"));
            let mut faulty = statements.clone();
            faulty.insert(at, "INSERT INTO nowhere VALUES(1)");
            let sql = faulty.join(";");
            let mut files = FILES;
            files[broken] = &sql;

            let before = u32::try_from(broken).unwrap();
            assert_eq!(
                migrate_account(&conn, &list(&files)),
                Err(Error::Migration {
                    version: before + 1,
                    code: 1
                })
            );
            assert!(conn.is_autocommit());
            assert_eq!(account_version(&conn), Ok(before));
            assert_eq!(tables(&conn), TABLES[broken - 1]);
            // The mended file goes on from there.
            migrate_account(&conn, &list(&FILES)).unwrap();
            assert_eq!(tables(&conn), TABLES[3]);
        }
    }
}

#[test]
fn a_failure_at_the_commit_leaves_the_account_at_the_version_before() {
    let dir = Dir::new();
    let conn = at_version_1(&dir.file("a.db"));
    // The reference is checked at the commit only. 787 is SQLITE_CONSTRAINT_FOREIGNKEY.
    let late = "CREATE TABLE p(x PRIMARY KEY);
                CREATE TABLE q(x REFERENCES p DEFERRABLE INITIALLY DEFERRED);
                INSERT INTO q VALUES(1)";
    assert_eq!(
        migrate_account(&conn, &list(&[FILES[0], late])),
        Err(Error::Migration {
            version: 2,
            code: 787
        })
    );
    assert!(conn.is_autocommit());
    assert_eq!(account_version(&conn), Ok(1));
    assert_eq!(tables(&conn), TABLES[0]);
}

#[test]
fn a_full_account_is_rolled_back_and_says_so() {
    let dir = Dir::new();
    let conn = at_version_1(&dir.file("a.db"));
    conn.execute_batch("PRAGMA max_page_count=10").unwrap();
    let large = "CREATE TABLE b(y); INSERT INTO b VALUES(zeroblob(100000))";
    // 13 is SQLITE_FULL.
    assert_eq!(
        migrate_account(&conn, &list(&[FILES[0], large])),
        Err(Error::Migration {
            version: 2,
            code: 13
        })
    );
    assert!(conn.is_autocommit());
    assert_eq!(account_version(&conn), Ok(1));
    assert_eq!(tables(&conn), TABLES[0]);
}

#[test]
fn an_account_that_another_connection_holds_for_writing_is_refused_and_not_changed() {
    let dir = Dir::new();
    let path = dir.file("a.db");
    let conn = at_version_1(&path);
    conn.busy_timeout(std::time::Duration::ZERO).unwrap();
    let other = open_database(&path).unwrap();
    other.execute_batch("BEGIN IMMEDIATE").unwrap();
    let before = content(&conn);
    // 5 is SQLITE_BUSY.
    assert_eq!(
        migrate_account(&conn, &list(&FILES)),
        Err(Error::Sqlite { code: 5 })
    );
    assert!(conn.is_autocommit());
    assert_eq!(account_version(&conn), Ok(1));
    assert_eq!(content(&conn), before);

    other.execute_batch("ROLLBACK").unwrap();
    migrate_account(&conn, &list(&FILES)).unwrap();
    assert_eq!(account_version(&conn), Ok(4));
}

/// Also one that sets the number the runner would have set, and one that takes it away.
#[test]
fn a_file_that_sets_the_version_itself_is_rolled_back() {
    for set in [2, 3, 0, -1] {
        let dir = Dir::new();
        let conn = at_version_1(&dir.file("a.db"));
        let sql = format!("CREATE TABLE b(y); PRAGMA user_version={set}");
        assert_eq!(
            migrate_account(&conn, &list(&[FILES[0], &sql])),
            Err(Error::MigrationSetVersion { version: 2 })
        );
        assert!(conn.is_autocommit());
        assert_eq!(account_version(&conn), Ok(1));
        assert_eq!(tables(&conn), TABLES[0]);
    }
}

#[test]
fn a_file_that_ends_its_transaction_or_changes_a_setting_is_told() {
    let dir = Dir::new();
    let conn = at_version_1(&dir.file("a.db"));
    assert_eq!(
        migrate_account(&conn, &list(&[FILES[0], "COMMIT; CREATE TABLE after(x)"])),
        Err(Error::MigrationEndedTransaction { version: 2 })
    );
    assert_eq!(account_version(&conn), Ok(1));
    assert_eq!(tables(&conn), TABLES[0]);
    assert_eq!(
        migrate_account(&conn, &list(&[FILES[0], "PRAGMA secure_delete=OFF"])),
        Err(Error::Setting(Setting::SecureDelete))
    );
    super::open::assert_five(&conn);
}

/// Another connection finishes the work between the first look and the write lock.
#[test]
fn an_account_that_another_connection_migrated_first_is_not_migrated_twice() {
    let dir = Dir::new();
    let path = dir.file("a.db");
    let conn = at_version_1(&path);
    let mut steps = 0;
    let mut faster = || {
        steps += 1;
        migrate_account(&open_database(&path).unwrap(), &list(&FILES)).unwrap();
    };
    migrate_account_in_steps(&conn, &list(&FILES), &mut faster).unwrap();
    assert_eq!(steps, 1);
    assert_eq!(account_version(&conn), Ok(4));
    assert_eq!(tables(&conn), TABLES[3]);
}

/// The file writes nothing, so only the start of the transaction can have taken the write lock.
#[test]
fn a_migration_of_an_account_holds_the_write_lock_from_its_start() {
    let dir = Dir::new();
    let path = dir.file("a.db");
    let conn = at_version_1(&path);
    let other = open_database(&path).unwrap();
    other.busy_timeout(std::time::Duration::ZERO).unwrap();

    let mut could_write = Vec::new();
    let mut step = || could_write.push(other.execute_batch("BEGIN IMMEDIATE; ROLLBACK").is_ok());
    let files = list(&[FILES[0], "SELECT count(*) FROM a"]);
    migrate_account_in_steps(&conn, &files, &mut step).unwrap();
    // Before the transaction, after the SQL, after the number, after the commit.
    assert_eq!(could_write, [true, false, false, true]);
}

#[test]
fn a_version_that_stands_only_in_the_log_is_read() {
    let dir = Dir::new();
    let path = dir.file("a.db");
    let writer = at_version_1(&path);
    writer
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA wal_autocheckpoint=0")
        .unwrap();
    migrate_account(&writer, &list(&FILES[..2])).unwrap();
    // The header of the file keeps `user_version` in bytes 60 to 63.
    assert_eq!(fs::read(&path).unwrap()[60..64], [0, 0, 0, 1]);
    let reader = crate::open::open_reader(&path).unwrap();
    assert_eq!(account_version(&reader), Ok(2));
}

#[test]
fn inv_7_a_refusal_of_an_account_shows_no_path_sql_or_value() {
    const MARKER: &str = "canary-4711";
    let dir = Dir::new();
    let conn = create_database(&dir.file(MARKER)).unwrap();
    let mut errors = vec![migrate_account(&conn, &list(&FILES)).unwrap_err()];
    conn.execute_batch(&format!("CREATE TABLE \"{MARKER}\"(x)"))
        .unwrap();
    errors.push(account_version(&conn).unwrap_err());
    conn.execute_batch("PRAGMA user_version=1").unwrap();
    for sql in [
        format!("INSERT INTO \"{MARKER}\" VALUES('{MARKER}'); PRAGMA user_version=4711"),
        format!("{MARKER} is no SQL"),
    ] {
        errors.push(migrate_account(&conn, &list(&[FILES[0], &sql])).unwrap_err());
    }
    assert_eq!(
        errors,
        [
            Error::NotCreated,
            Error::AccountVersion,
            Error::MigrationSetVersion { version: 2 },
            Error::Migration {
                version: 2,
                code: 1
            },
        ]
    );
    for error in errors {
        let shown = format!("{error} {error:?}");
        assert!(!shown.contains("4711"), "{shown}");
        assert_ne!(error.to_string(), "");
    }
}
