//! What the caller sees when a step fails, and what the spool does then.

use std::io::ErrorKind;

use super::*;
use crate::fake::Fault;

/// The operations of a commit, counted from its first.
const SYNC_FILE: usize = 0;
const RENAME: usize = 2;
const SYNC_READY: usize = 3;

fn fail_in(fs: &FakeFs, operation: usize) {
    fs.fail(fs.operations() + operation, Fault::ErrorBefore);
}

#[test]
fn a_failed_file_sync_or_rename_stores_nothing_and_leaves_nothing() {
    for step in [SYNC_FILE, RENAME] {
        let (fs, spool) = empty_spool(PLENTY);
        let writer = spool.create(name("a")).unwrap().write(b"one").unwrap();
        fail_in(&fs, step);
        assert!(matches!(writer.commit(), Err(Error::Io(_))));
        assert_eq!(live(&fs), Disk::new());
        assert_eq!(spool.used_bytes().unwrap(), 0);
        store(&spool, "a", b"one").unwrap();
    }
}

#[test]
fn a_failed_write_stores_nothing_and_leaves_nothing() {
    let (fs, spool) = empty_spool(PLENTY);
    let writer = spool.create(name("a")).unwrap().write(b"one").unwrap();
    fail_in(&fs, 0);
    assert!(matches!(writer.write(b"two"), Err(Error::Io(_))));
    assert_eq!(live(&fs), Disk::new());
    assert_eq!(spool.used_bytes().unwrap(), 0);
}

#[test]
fn a_full_disk_is_no_room_at_every_step() {
    for error in [ErrorKind::StorageFull, ErrorKind::QuotaExceeded] {
        let (fs, spool) = empty_spool(PLENTY);
        fs.fail_next(error);
        assert!(matches!(spool.create(name("a")), Err(Error::NoRoom)));

        let writer = spool.create(name("a")).unwrap();
        fs.fail_next(error);
        assert!(matches!(writer.write(b"one"), Err(Error::NoRoom)));

        let writer = spool.create(name("a")).unwrap().write(b"one").unwrap();
        fs.fail_next(error);
        assert!(matches!(writer.commit(), Err(Error::NoRoom)));
        assert_eq!(live(&fs), Disk::new());
    }
}

#[test]
fn after_a_failed_directory_sync_every_call_fails_until_the_next_start() {
    let (fs, spool) = empty_spool(PLENTY);
    store(&spool, "taken", b"1").unwrap();
    store(&spool, "read", b"2").unwrap();
    let taken = spool.take(&name("taken")).unwrap();
    let mut read = spool.take(&name("read")).unwrap();
    let to_write = spool.create(name("write")).unwrap();
    let to_commit = spool.create(name("commit")).unwrap();
    let mut listing = spool.ready().unwrap();

    let writer = spool.create(name("a")).unwrap().write(b"one").unwrap();
    fail_in(&fs, SYNC_READY);
    assert!(matches!(writer.commit(), Err(Error::Io(_))));

    let stopped = |error: Option<Error>| assert!(matches!(error, Some(Error::Stopped)));
    let before = live(&fs);
    stopped(listing.next().and_then(Result::err));
    stopped(spool.create(name("b")).err());
    stopped(spool.ready().err());
    stopped(spool.take(&name("a")).err());
    stopped(spool.used_bytes().err());
    stopped(to_write.write(b"x").err());
    stopped(to_commit.commit().err());
    stopped(taken.remove().err());
    assert!(read.read(&mut [0; 1]).is_err());
    drop(read);
    assert_eq!(live(&fs), before);

    drop(listing);
    drop(spool);
    let (spool, found) = open(&fs, PLENTY).unwrap();
    assert_eq!((found.removed, found.returned), (2, 2));
    assert_eq!(listed(&spool), ["a", "read", "taken"].map(name).into());
}

#[test]
fn a_record_that_could_not_be_removed_is_stored_again() {
    let (fs, spool) = empty_spool(PLENTY);
    store(&spool, "a", b"one").unwrap();
    let taken = spool.take(&name("a")).unwrap();
    fail_in(&fs, 0);
    assert!(matches!(taken.remove(), Err(Error::Io(_))));
    assert_eq!(spool.used_bytes().unwrap(), 3);
    assert_eq!(listed(&spool), [name("a")].into());
    spool.take(&name("a")).unwrap().remove().unwrap();
}

#[test]
fn a_removal_that_was_not_synced_stops_the_spool() {
    let (fs, spool) = empty_spool(PLENTY);
    store(&spool, "a", b"one").unwrap();
    let taken = spool.take(&name("a")).unwrap();
    fail_in(&fs, 1);
    assert!(matches!(taken.remove(), Err(Error::Io(_))));
    assert!(matches!(spool.used_bytes(), Err(Error::Stopped)));
}

#[test]
fn a_file_that_cannot_be_cleaned_up_is_reported_and_stays_counted() {
    let (fs, spool) = empty_spool(4);
    let writer = spool.create(name("a")).unwrap().write(b"one").unwrap();
    fail_in(&fs, 0);
    // "No room" alone would hide that the removal failed.
    assert!(matches!(writer.write(b"two"), Err(Error::Io(_))));
    assert_eq!(spool.used_bytes().unwrap(), 3);
    assert!(matches!(spool.create(name("a")), Err(Error::NameTaken)));
}

#[test]
fn a_dropped_writer_or_record_that_cannot_be_moved_away_stops_the_spool() {
    let (fs, spool) = empty_spool(PLENTY);
    let writer = spool.create(name("a")).unwrap();
    fail_in(&fs, 0);
    drop(writer);
    assert!(matches!(spool.used_bytes(), Err(Error::Stopped)));

    let (fs, spool) = empty_spool(PLENTY);
    store(&spool, "a", b"one").unwrap();
    let taken = spool.take(&name("a")).unwrap();
    fail_in(&fs, 1);
    drop(taken);
    assert!(matches!(spool.used_bytes(), Err(Error::Stopped)));
    drop(spool);
    let (spool, _) = open(&fs, PLENTY).unwrap();
    assert_eq!(listed(&spool), [name("a")].into());
}

#[test]
fn inv_7_no_error_and_no_debug_text_names_a_file() {
    assert_eq!(format!("{:?}", name("secret")), "Name(..)");
    let io = || std::io::Error::from(ErrorKind::PermissionDenied);
    let texts = [
        (Error::NoRoom, "no room in the spool"),
        (Error::BadName, "not a record name"),
        (Error::NameTaken, "the name is in use"),
        (Error::NotFound, "no such record"),
        (Error::Stopped, "the spool has stopped"),
        (Error::Locked, "the spool is open already"),
        (
            Error::BadDirectory,
            "a spool directory is missing or misplaced",
        ),
        (Error::Io(io()), "input or output failed: permission denied"),
    ];
    for (error, text) in texts {
        assert_eq!(error.to_string(), text);
    }
}
