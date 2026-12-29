use std::os::unix::fs::PermissionsExt;

use super::*;
use crate::open::{in_force, open_reader};
use crate::{Error, Setting};

#[test]
fn the_bundled_sqlite_is_linked() {
    // Another one comes in if the build sees LIBSQLITE3_SYS_USE_PKG_CONFIG.
    assert_eq!(rusqlite::version(), "3.55.0");
}

#[test]
fn a_new_database_has_the_five_settings_and_keeps_them_when_it_opens_again() {
    let dir = Dir::new();
    let path = dir.file("a.db");
    let conn = create(&path).unwrap();
    assert_five(&conn);
    drop(conn);
    let writer = open_database(&path).unwrap();
    assert_five(&writer);
    assert_five(&open_reader(&path).unwrap());
}

/// Reads the settings with SQL of its own, not with the check of the product.
pub(super) fn assert_five(conn: &Connection) {
    let read = |name: &str| -> Value {
        conn.query_row(&format!("PRAGMA {name}"), [], |row| row.get(0))
            .unwrap()
    };
    assert_eq!(read("journal_mode"), Value::Text("wal".into()));
    assert_eq!(read("synchronous"), Value::Integer(2)); // FULL
    assert_eq!(read("foreign_keys"), Value::Integer(1));
    assert_eq!(read("secure_delete"), Value::Integer(1));
    assert_eq!(read("trusted_schema"), Value::Integer(0));
}

#[test]
fn a_setting_that_is_not_in_force_is_named() {
    let dir = Dir::new();
    let conn = create(&dir.file("a.db")).unwrap();
    for (sql, setting) in [
        ("PRAGMA synchronous=NORMAL", Setting::Synchronous),
        ("PRAGMA foreign_keys=OFF", Setting::ForeignKeys),
        ("PRAGMA secure_delete=FAST", Setting::SecureDelete),
        ("PRAGMA trusted_schema=ON", Setting::TrustedSchema),
        ("PRAGMA journal_mode=DELETE", Setting::Wal),
    ] {
        conn.execute_batch(sql).unwrap();
        assert_eq!(in_force(&conn), Err(Error::Setting(setting)));
        crate::open::configure(&conn).unwrap();
    }
}

#[test]
fn a_database_that_cannot_use_wal_is_refused() {
    let conn = Connection::open_in_memory().unwrap();
    assert_eq!(
        crate::open::configure(&conn),
        Err(Error::Setting(Setting::Wal))
    );
}

#[test]
fn a_missing_database_is_an_error_and_stays_missing() {
    let dir = Dir::new();
    let path = dir.file("a.db");
    assert_eq!(open_database(&path).unwrap_err(), Error::NoDatabase);
    assert_eq!(open_reader(&path).unwrap_err(), Error::NoDatabase);
    assert_eq!(dir.names().len(), 0);
}

#[test]
fn a_path_that_cannot_be_looked_up_is_not_taken_for_a_missing_database() {
    let dir = Dir::new();
    let below_a_file = dir.database("a.db").join("b.db");
    assert_eq!(
        open_database(&below_a_file).unwrap_err(),
        Error::Io(std::io::ErrorKind::NotADirectory)
    );
}

/// The entry of a new file is made durable through its directory. Without the right to read the directory
/// that fails, and neither call may report success or leave its file. Root has the right, so this test
/// fails for root.
#[test]
fn a_directory_that_cannot_be_synced_is_an_error_and_leaves_no_file() {
    let dir = Dir::new();
    let source = open_database(&dir.database("a.db")).unwrap();
    let locked = dir.file("locked");
    fs::create_dir(&locked).unwrap();
    let mode = |mode| fs::set_permissions(&locked, fs::Permissions::from_mode(mode)).unwrap();
    mode(0o300);
    let results = [
        create(&locked.join("b.db")).map(drop),
        crate::copy(&source, &locked.join("c.db")),
    ];
    mode(0o700);
    let denied = Err(Error::Io(std::io::ErrorKind::PermissionDenied));
    assert_eq!(results, [denied, denied]);
    assert_eq!(fs::read_dir(&locked).unwrap().count(), 0);
}

#[test]
fn an_empty_file_is_no_database() {
    let dir = Dir::new();
    let path = dir.file("a.db");
    fs::write(&path, "").unwrap();
    assert_eq!(open_database(&path).unwrap_err(), Error::NoDatabase);
    assert_eq!(fs::read(&path).unwrap(), b"");
}

#[test]
fn a_file_shorter_than_a_header_is_no_database_and_is_not_changed() {
    let dir = Dir::new();
    let real = fs::read(dir.database("real.db")).unwrap();
    let path = dir.file("a.db");
    for length in (0..=14).chain([99]) {
        for bytes in [&real[..length], &vec![b'x'; length]] {
            fs::write(&path, bytes).unwrap();
            assert_eq!(open_database(&path).unwrap_err(), Error::NoDatabase);
            assert_eq!(open_reader(&path).unwrap_err(), Error::NoDatabase);
            assert_eq!(fs::read(&path).unwrap(), bytes, "{length} bytes");
            assert_eq!(dir.names(), ["a.db", "real.db"]);
        }
    }
    // From the header on it is for SQLite to say. 26 is SQLITE_NOTADB.
    fs::write(&path, [b'x'; 100]).unwrap();
    assert_eq!(
        open_database(&path).unwrap_err(),
        Error::Sqlite { code: 26 }
    );
}

#[test]
fn a_file_that_is_no_database_is_refused_and_not_changed() {
    let dir = Dir::new();
    let path = dir.file("a.db");
    let text = "not a database ".repeat(400);
    fs::write(&path, &text).unwrap();
    // 26 is SQLITE_NOTADB.
    assert_eq!(
        open_database(&path).unwrap_err(),
        Error::Sqlite { code: 26 }
    );
    assert_eq!(fs::read_to_string(&path).unwrap(), text);
}

#[test]
fn a_database_that_exists_is_not_created_again() {
    let dir = Dir::new();
    let path = dir.database("a.db");
    assert_eq!(create(&path).unwrap_err(), Error::DatabaseExists);
    assert_eq!(tables(&open_database(&path).unwrap()), ["t"]);
}

#[test]
fn a_new_database_needs_its_directory() {
    let dir = Dir::new();
    assert_eq!(
        create(&dir.file("none/a.db")).unwrap_err(),
        Error::Io(std::io::ErrorKind::NotFound)
    );
}

#[test]
fn a_path_that_sqlite_would_read_in_another_way_is_refused() {
    for path in [
        "",
        ":memory:",
        "a.db",
        "file:/a.db",
        "file:a.db?mode=memory",
    ] {
        assert_eq!(open_database(path.as_ref()).unwrap_err(), Error::Path);
        assert_eq!(create(path.as_ref()).unwrap_err(), Error::Path);
    }
}
