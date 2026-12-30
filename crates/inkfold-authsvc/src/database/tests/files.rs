//! Making and opening the file, and what is in it.

use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use inkfold_tenancy::Error as Tenancy;

use super::*;

fn open_error(dir: &Dir) -> Option<Error> {
    AuthDb::open(&dir.file(), RULES, NOW).err()
}

fn schema(conn: &Connection) -> i64 {
    count(conn, "sqlite_schema")
}

#[test]
fn a_missing_file_is_an_error_and_stays_missing() {
    let dir = Dir::new();
    assert_eq!(open_error(&dir), Some(Error::Database(Tenancy::NoDatabase)));
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 0);
}

#[test]
fn a_file_that_exists_is_not_made_again() {
    let (dir, db) = new_database();
    let before = content(&db.conn);
    let again = AuthDb::create(&dir.file(), NOW);
    assert_eq!(again, Err(Error::Database(Tenancy::DatabaseExists)));
    assert_eq!(content(&dir.open().conn), before);
}

#[test]
fn a_file_that_cannot_be_finished_is_removed() {
    let dir = Dir::new();
    let bad = Migration {
        version: 1,
        sql: "CREATE TABLE a(x); no SQL",
    };
    assert!(AuthDb::create_with(&dir.file(), NOW, &[bad]).is_err());
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 0);
    AuthDb::create(&dir.file(), NOW).unwrap();
}

/// Without this check each of the two would get empty tables, and every *spent* token would be forgotten.
#[test]
fn a_file_without_our_tables_gets_none() {
    let empty = Dir::new();
    drop(inkfold_tenancy::create_database(&empty.file()).unwrap());
    let other = Dir::new();
    let conn = inkfold_tenancy::create_database(&other.file()).unwrap();
    let sql = MIGRATIONS[0]
        .sql
        .lines()
        .find(|line| line.contains("migration(db"))
        .unwrap();
    migrate(&conn, "system", 5, &[Migration { version: 1, sql }]).unwrap();
    drop(conn);
    for (dir, tables) in [(empty, 0), (other, 1)] {
        assert_eq!(open_error(&dir), Some(Error::Database(Tenancy::NoDatabase)));
        let conn = inkfold_tenancy::open_database(&dir.file()).unwrap();
        assert_eq!(schema(&conn), tables);
    }
}

#[test]
fn a_file_of_a_newer_version_is_left_alone() {
    let (dir, db) = new_database();
    let newer = "INSERT INTO migration VALUES('auth', 2, 7)";
    db.conn.execute(newer, []).unwrap();
    let before = content(&db.conn);
    drop(db);
    assert_eq!(
        open_error(&dir),
        Some(Error::Database(Tenancy::DatabaseNewer))
    );
    let conn = inkfold_tenancy::open_database(&dir.file()).unwrap();
    assert_eq!((count(&conn, "migration"), content(&conn)), (2, before));
}

#[test]
fn the_tables_are_the_contract_and_the_log_has_its_time() {
    let (_dir, db) = new_database();
    let mut statement = db
        .conn
        .prepare("SELECT sql FROM sqlite_schema WHERE sql IS NOT NULL")
        .unwrap();
    let rows = statement.query_map([], |row| row.get(0)).unwrap();
    let mut ours: Vec<String> = rows.map(Result::unwrap).collect();
    let contract = include_str!("../../../../../spec/auth.sql");
    let lines = contract.lines().filter(|line| !line.starts_with("--"));
    let mut theirs: Vec<_> = lines.map(|line| line.trim_end_matches(';')).collect();
    ours.sort();
    theirs.sort_unstable();
    assert_eq!(ours, theirs);
    let log = db.conn.query_row("SELECT * FROM migration", [], |row| {
        Ok((row.get(0)?, row.get(1)?, row.get(2)?))
    });
    assert_eq!(log, Ok(("auth".to_owned(), 1, NOW.cast_signed())));
}

fn set_mode(path: &str, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// The order that a review measured on `system.db`: the refusal itself leaves a `-wal` that cannot be written, and
/// `is_readonly` alone says yes once the rights of the main file are repaired.
#[test]
fn a_file_that_can_be_read_and_not_written_does_not_open() {
    let (dir, mut db) = new_database();
    let first = tokens_without_login(&mut db, PHONE, NOW).unwrap();
    drop(db);
    let main = dir.file().to_str().unwrap().to_owned();
    let (wal, shm) = (format!("{main}-wal"), format!("{main}-shm"));

    set_mode(&main, 0o444);
    assert_eq!(open_error(&dir), Some(Error::ReadOnly));

    set_mode(&main, 0o644);
    let conn = inkfold_tenancy::open_database(&dir.file()).unwrap();
    assert_eq!(conn.is_readonly("main"), Ok(false));
    drop(conn);
    assert_eq!(open_error(&dir), Some(Error::ReadOnly));

    set_mode(&wal, 0o644);
    set_mode(&shm, 0o644);
    let ended = dir.open().log_out(&hash(&first.access_token), NOW);
    assert_eq!(ended, Ok(Ok(())));
}

/// A connection that loses the right to write later says so too.
#[test]
fn a_write_that_is_refused_later_is_read_only_and_never_an_answer() {
    let (_dir, mut db) = new_database();
    let first = tokens_without_login(&mut db, PHONE, NOW).unwrap();
    db.conn.pragma_update(None, "query_only", true).unwrap();
    let ended = db.log_out(&hash(&first.access_token), NOW);
    assert_eq!(ended, Err(Error::ReadOnly));
    assert!(
        db.find_access(&hash(&first.access_token), NOW)
            .unwrap()
            .is_some()
    );
}

/// Rows that another process left in the log may not be on the disk yet. Opening brings them there.
#[test]
fn opening_moves_the_log_into_the_file() {
    let (dir, mut db) = new_database();
    tokens_without_login(&mut db, PHONE, NOW).unwrap();
    let copied = |to: &Dir| {
        fs::copy(dir.file(), to.file()).unwrap();
        inkfold_tenancy::open_database(&to.file()).map(|conn| count(&conn, "refresh_token"))
    };
    assert_ne!(copied(&Dir::new()), Ok(1));
    let _second = dir.open();
    assert_eq!(copied(&Dir::new()), Ok(1));
}

/// The reader keeps the log in use, so the checkpoint reports *busy* in its answer and not as an error.
#[test]
fn a_log_that_cannot_be_moved_into_the_file_stops_the_opening() {
    let (dir, mut db) = new_database();
    tokens_without_login(&mut db, PHONE, NOW).unwrap();
    let reader = db.read().unwrap();
    assert_eq!(count(&reader, "refresh_token"), 1);
    assert_eq!(open_error(&dir), Some(Error::Busy));
    drop(reader);
    dir.open();
}

#[test]
fn a_second_connection_opens_beside_an_idle_one_and_both_work() {
    let (dir, mut one) = new_database();
    let first = tokens_without_login(&mut one, PHONE, NOW).unwrap();
    assert_eq!(
        one.find_refresh(PHONE, &hash("unknown"), NOW),
        Ok(Judgment::Unknown)
    );
    let mut two = dir.open();
    let second = pair(two.refresh(PHONE, &hash(&first.refresh_token), NOW));
    let used = one.use_access(&hash(&second.access_token), NOW);
    assert_eq!(used, Ok(Ok(())));
    let sent = hash(&first.refresh_token);
    assert_eq!(two.find_refresh(PHONE, &sent, NOW), Ok(Judgment::LateCopy));
}

/// The tests of the rules set `synchronous` themselves, so this is where the product's value is seen.
#[test]
fn an_open_connection_has_the_settings_of_the_spec() {
    let (_dir, db) = new_database();
    for (name, wanted) in [
        ("synchronous", 2),
        ("foreign_keys", 1),
        ("secure_delete", 1),
        ("trusted_schema", 0),
    ] {
        let value = db.conn.pragma_query_value(None, name, |row| row.get(0));
        assert_eq!(value, Ok(wanted), "{name}");
    }
    let mode = db
        .conn
        .pragma_query_value(None, "journal_mode", |row| row.get(0));
    assert_eq!(mode, Ok("wal".to_owned()));
}

/// A row that refers to nothing, checked only at the `COMMIT`, makes that fail.
#[test]
fn a_commit_that_fails_gives_no_answer_and_changes_nothing() {
    let (_dir, mut db) = new_database();
    let first = tokens_without_login(&mut db, PHONE, NOW).unwrap();
    let before = content(&db.conn);
    let write = db.begin().unwrap();
    let conn = &write.transaction;
    conn.pragma_update(None, "defer_foreign_keys", true)
        .unwrap();
    let row = params![
        [8_u8; 32],
        [9_u8; 16],
        [8_u8; 32],
        JKT,
        "login",
        NOW.cast_signed() + 900
    ];
    conn.execute(sql::ADD_ACCESS, row).unwrap();
    let (_, old) = state(conn, PHONE, NOW).unwrap().unwrap();
    let step = old.clone().logout(&hash(&first.access_token), NOW);
    let code = ffi::SQLITE_CONSTRAINT_FOREIGNKEY;
    let failed = Error::Database(Tenancy::Sqlite { code });
    assert_eq!(write.store(&old, NOW, step), Err(failed));
    assert!(db.conn.is_autocommit());
    assert_eq!(content(&db.conn), before);
}

#[test]
fn a_lock_that_is_held_too_long_is_an_error_and_changes_nothing() {
    let (dir, mut db) = new_database();
    let first = tokens_without_login(&mut db, PHONE, NOW).unwrap();
    let wait: i64 = db
        .conn
        .pragma_query_value(None, "busy_timeout", |row| row.get(0))
        .unwrap();
    assert_eq!(wait, 5000);
    db.conn.busy_timeout(Duration::from_millis(20)).unwrap();
    let before = content(&db.conn);

    let mut other = dir.open();
    let held = other.begin().unwrap();
    let refresh = db.refresh(PHONE, &hash(&first.refresh_token), NOW);
    assert_eq!(refresh.err(), Some(Error::Busy));
    let ended = db.log_out(&hash(&first.access_token), NOW);
    assert_eq!(ended, Err(Error::Busy));
    // A question does not wait.
    assert!(
        db.find_access(&hash(&first.access_token), NOW)
            .unwrap()
            .is_some()
    );
    drop(held);
    assert_eq!(content(&db.conn), before);
    pair(db.refresh(PHONE, &hash(&first.refresh_token), NOW));
}

fn found(dir: &Dir, wanted: &[u8]) -> bool {
    let files = fs::read_dir(&dir.0).unwrap();
    files.into_iter().any(|file| {
        let bytes = fs::read(file.unwrap().path()).unwrap();
        bytes.windows(wanted.len()).any(|bytes| bytes == wanted)
    })
}

/// In the main file and in the log.
#[test]
fn inv_7_no_file_holds_the_text_of_a_token() {
    let (dir, mut db) = new_database();
    let first = tokens_without_login(&mut db, PHONE, NOW).unwrap();
    let second = pair(db.refresh(PHONE, &hash(&first.refresh_token), NOW));
    assert_eq!(db.use_access(&hash(&second.access_token), NOW), Ok(Ok(())));
    for token in [&first, &second].map(|pair| [&pair.access_token, &pair.refresh_token]) {
        for token in token {
            // The search finds what is there.
            assert!(found(&dir, &hash(token).0));
            assert!(!found(&dir, token.as_bytes()));
        }
    }
}

#[test]
fn inv_7_an_error_shows_a_number_at_most() {
    let conn = Connection::open_in_memory().unwrap();
    let error = conn.execute("SELECT 'marker' FROM marker", []).unwrap_err();
    let error = Error::from(error);
    assert_eq!(error, Error::Database(Tenancy::Sqlite { code: 1 }));
    assert_eq!(error.to_string(), "SQLite failed with code 1");
    let read_only = Error::ReadOnly.to_string();
    assert_eq!(read_only, "the login database cannot be written");
    for text in [error.to_string(), format!("{error:?}")] {
        assert!(!text.contains("marker"));
    }
}
