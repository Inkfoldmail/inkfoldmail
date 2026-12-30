use super::*;
use crate::{Error, copy};

fn source(dir: &Dir) -> Connection {
    let conn = create_database(&dir.file("a.db")).unwrap();
    crate::migrate(&conn, "system", 5, &list(&FILES)).unwrap();
    conn
}

#[test]
fn a_copy_holds_the_same_rows_and_opens_with_the_five_settings() {
    let dir = Dir::new();
    let conn = source(&dir);
    let target = dir.file("copy.db");
    copy(&conn, &target).unwrap();
    // Nothing but the one file belongs to the copy.
    assert_eq!(dir.names(), ["a.db", "a.db-shm", "a.db-wal", "copy.db"]);

    let copied = open_database(&target).unwrap();
    super::open::assert_five(&copied);
    assert_intact(&copied);
    assert_eq!(content(&copied), content(&conn));
}

#[test]
fn a_target_that_exists_is_refused_and_not_touched() {
    let dir = Dir::new();
    let conn = source(&dir);
    let target = dir.file("copy.db");
    for before in ["", "something"] {
        fs::write(&target, before).unwrap();
        assert_eq!(copy(&conn, &target), Err(Error::TargetExists));
        assert_eq!(fs::read_to_string(&target).unwrap(), before);
    }
    fs::remove_file(&target).unwrap();
    std::os::unix::fs::symlink(dir.file("nowhere"), &target).unwrap();
    assert_eq!(copy(&conn, &target), Err(Error::TargetExists));
    assert!(!dir.file("nowhere").exists());
}

#[test]
fn a_target_that_sqlite_would_read_in_another_way_is_refused() {
    let dir = Dir::new();
    let conn = source(&dir);
    for target in ["", "copy.db", "file:copy.db", "file:/copy.db"] {
        assert_eq!(copy(&conn, target.as_ref()), Err(Error::Path));
    }
    let odd = std::os::unix::ffi::OsStrExt::from_bytes(b"/\xff");
    let odd: &std::ffi::OsStr = odd;
    assert_eq!(copy(&conn, odd.as_ref()), Err(Error::Path));
}

#[test]
fn a_failed_copy_leaves_no_file() {
    let dir = Dir::new();
    let conn = source(&dir);
    // VACUUM is an error inside a transaction.
    conn.execute_batch("BEGIN").unwrap();
    let target = dir.file("copy.db");
    assert_eq!(copy(&conn, &target), Err(Error::Sqlite { code: 1 }));
    assert!(!target.exists());
}
