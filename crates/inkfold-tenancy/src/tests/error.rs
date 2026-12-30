use std::io;
use std::time::Duration;

use super::*;
use crate::{AccountDbPool, Error, copy, migrate};

const MARKER: &str = "canary-4711";

/// Provokes failures with the marker in the path, the key, the SQL and a stored value.
#[test]
fn inv_7_an_error_shows_no_path_key_sql_or_value() {
    let dir = Dir::new();
    let home = dir.file(MARKER);
    fs::create_dir(&home).unwrap();
    let path = home.join("a.db");
    let conn = create_database(&path).unwrap();
    let not_one = home.join("text.db");
    fs::write(&not_one, MARKER.repeat(500)).unwrap();

    let mut errors = vec![
        open_database(&home.join("none.db")).unwrap_err(),
        open_database(&home).unwrap_err(),
        open_database(&not_one).unwrap_err(),
        open_database(MARKER.as_ref()).unwrap_err(),
        create_database(&path).unwrap_err(),
        create_database(&home.join("none/a.db")).unwrap_err(),
        copy(&conn, &path).unwrap_err(),
        copy(&conn, &home.join("none/a.db")).unwrap_err(),
    ];
    for sql in [
        format!("INSERT INTO \"{MARKER}\" VALUES(1)"),
        format!("{MARKER} is no SQL"),
        format!("CREATE TABLE v(x UNIQUE); INSERT INTO v VALUES('{MARKER}'),('{MARKER}')"),
        format!(
            "CREATE TABLE \"{MARKER}\"(x CHECK(x='{MARKER}')); INSERT INTO \"{MARKER}\" VALUES(1)"
        ),
    ] {
        errors.push(migrate(&conn, MARKER, 0, &list(&[&sql])).unwrap_err());
    }
    conn.execute_batch(MIGRATION_TABLE).unwrap();
    conn.execute("INSERT INTO migration VALUES(?1, ?1, 0)", [MARKER])
        .unwrap();
    errors.push(migrate(&conn, MARKER, 0, &list(&FILES)).unwrap_err());

    let pool =
        AccountDbPool::new(8192, move |key: &String| home.join(key), Duration::default).unwrap();
    errors.push(pool.writer(&MARKER.into(), Duration::ZERO).unwrap_err());

    for error in errors {
        let shown = format!("{error} {error:?}");
        assert!(!shown.contains(MARKER), "{shown}");
        assert_ne!(error.to_string(), "");
        assert!(std::error::Error::source(&error).is_none());
    }
    let lease = pool.writer(&"a.db".into(), Duration::ZERO).unwrap();
    assert_eq!(format!("{lease:?}"), "Lease");
}

#[test]
fn a_full_disk_is_told_apart() {
    for kind in [io::ErrorKind::StorageFull, io::ErrorKind::QuotaExceeded] {
        assert_eq!(Error::from(io::Error::from(kind)), Error::NoSpace);
    }
    let dir = Dir::new();
    let conn = create_database(&dir.file("a.db")).unwrap();
    conn.execute_batch("PRAGMA max_page_count=2; CREATE TABLE t(x)")
        .unwrap();
    let full = conn.execute_batch("INSERT INTO t VALUES(zeroblob(100000))");
    assert_eq!(Error::from(full.unwrap_err()), Error::NoSpace);
}
