//! What the caller sees when a step fails, and what the spool does then.

use std::io::ErrorKind;

use super::*;
use crate::fake::Fault;
use crate::fs::Fs;

/// The operations of a commit, counted from its first.
const SYNC_FILE: usize = 0;
const LOOK: usize = 1;
const RENAME: usize = 2;
const SYNC_READY: usize = 3;
const SYNC_TMP: usize = 4;
const LOOK_AFTER_A_FAILED_RENAME: usize = 3;

fn fail_in(fs: &FakeFs, operation: usize) {
    fs.fail(fs.operations() + operation, Fault::ErrorBefore);
}

#[test]
fn a_failed_file_sync_or_rename_stores_nothing_and_leaves_nothing() {
    for step in [SYNC_FILE, RENAME] {
        let (fs, spool) = empty_spool(PLENTY);
        let writer = spool.create_raw(name("a")).unwrap().write(b"one").unwrap();
        fail_in(&fs, step);
        assert!(matches!(writer.commit(), Err(Error::Io(_))));
        assert_eq!(live(&fs), Disk::new());
        assert_eq!(spool.used_bytes().unwrap(), 0);
        store(&spool, "a", b"one").unwrap();
    }
}

#[test]
fn fr_3_a_rename_that_was_done_but_reports_an_error_stops_the_spool() {
    let (fs, spool) = empty_spool(PLENTY);
    let writer = spool.create_raw(name("a")).unwrap().write(b"one").unwrap();
    fs.fail(fs.operations() + RENAME, Fault::ErrorAfter);
    // The injected error, not one of a clean-up that finds nothing.
    let error = writer.commit().unwrap_err();
    assert!(matches!(error, Error::Io(error) if error.kind() == ErrorKind::Other));
    assert!(matches!(spool.take(&name("a")), Err(Error::Stopped)));

    drop(spool);
    let (spool, found) = open(&fs, PLENTY).unwrap();
    assert_eq!(found, Recovered::default());
    assert_eq!(spool.used_bytes().unwrap(), 3);
    assert_eq!(live(&fs), disk(&[(Dir::Ready, "a.vsp", b"one")]));
    spool.take(&name("a")).unwrap().remove().unwrap();
}

#[test]
fn a_look_that_fails_after_a_failed_rename_stops_the_spool() {
    for rename in [Fault::ErrorBefore, Fault::ErrorAfter] {
        let (fs, spool) = empty_spool(PLENTY);
        let writer = spool.create_raw(name("a")).unwrap().write(b"one").unwrap();
        fs.fail(fs.operations() + RENAME, rename);
        fail_in(&fs, LOOK_AFTER_A_FAILED_RENAME);
        assert!(matches!(writer.commit(), Err(Error::Io(_))));
        assert!(matches!(spool.used_bytes(), Err(Error::Stopped)));
        // Nothing was deleted: the next start decides.
        assert_eq!(fs.bytes(), 3);

        drop(spool);
        let (spool, found) = open(&fs, PLENTY).unwrap();
        let done = rename == Fault::ErrorAfter;
        assert_eq!(found.removed, u64::from(!done));
        assert_eq!(listed(&spool).len(), usize::from(done));
    }
}

#[test]
fn a_look_that_fails_before_the_rename_stores_nothing_and_does_not_stop() {
    let (fs, spool) = empty_spool(PLENTY);
    let writer = spool.create_raw(name("a")).unwrap().write(b"one").unwrap();
    fail_in(&fs, LOOK);
    assert!(matches!(writer.commit(), Err(Error::Io(_))));
    assert_eq!(live(&fs), Disk::new());
    assert_eq!(spool.used_bytes().unwrap(), 0);
    store(&spool, "a", b"one").unwrap();
}

/// A file that comes into `ready` while a record of that name is being written.
fn intrude(fs: &FakeFs, stem: &str, bytes: &[u8]) {
    let mut file = fs.create(Dir::Ready, name(stem).as_str()).unwrap();
    file.write(bytes).unwrap();
}

#[test]
fn a_commit_onto_a_used_name_is_refused_and_changes_no_stored_byte() {
    let (fs, spool) = empty_spool(PLENTY);
    let writer = spool.create_raw(name("a")).unwrap().write(b"new").unwrap();
    intrude(&fs, "a", b"old");
    assert!(matches!(writer.commit(), Err(Error::NameTaken)));
    assert_eq!(live(&fs), disk(&[(Dir::Ready, "a.vsp", b"old")]));
    store(&spool, "b", b"two").unwrap();
}

#[test]
fn a_refused_commit_that_cannot_be_cleaned_up_stops_the_spool() {
    let (fs, spool) = empty_spool(PLENTY);
    let writer = spool.create_raw(name("a")).unwrap().write(b"new").unwrap();
    intrude(&fs, "a", b"old");
    fail_in(&fs, LOOK + 1);
    assert!(matches!(writer.commit(), Err(Error::NameTaken)));
    assert!(matches!(spool.used_bytes(), Err(Error::Stopped)));
}

#[test]
fn a_failed_write_stores_nothing_and_leaves_nothing() {
    let (fs, spool) = empty_spool(PLENTY);
    let writer = spool.create_raw(name("a")).unwrap().write(b"one").unwrap();
    fail_in(&fs, 0);
    assert!(matches!(writer.write(b"two"), Err(Error::Io(_))));
    assert_eq!(live(&fs), Disk::new());
    assert_eq!(spool.used_bytes().unwrap(), 0);
}

#[test]
fn a_full_disk_is_no_room_at_every_step() {
    for error in [ErrorKind::StorageFull, ErrorKind::QuotaExceeded] {
        let (fs, spool) = empty_spool(PLENTY);
        fs.set_error(error);
        fail_in(&fs, 0);
        assert!(matches!(spool.create_raw(name("a")), Err(Error::NoRoom)));

        let writer = spool.create_raw(name("a")).unwrap();
        fail_in(&fs, 0);
        assert!(matches!(writer.write(b"one"), Err(Error::NoRoom)));

        let writer = spool.create_raw(name("a")).unwrap().write(b"one").unwrap();
        fail_in(&fs, 0);
        assert!(matches!(writer.commit(), Err(Error::NoRoom)));
        assert_eq!(live(&fs), Disk::new());

        let writer = spool.create_raw(name("a")).unwrap().write(b"one").unwrap();
        fail_in(&fs, RENAME);
        assert!(matches!(writer.commit(), Err(Error::NoRoom)));
        assert_eq!(live(&fs), Disk::new());
        assert_eq!(spool.used_bytes().unwrap(), 0);
        store(&spool, "a", b"one").unwrap();
    }
}

#[test]
fn after_a_failed_directory_sync_every_call_fails_until_the_next_start() {
    let (fs, spool) = empty_spool(PLENTY);
    store(&spool, "taken", b"1").unwrap();
    store(&spool, "read", b"2").unwrap();
    let taken = spool.take(&name("taken")).unwrap();
    let held = spool.take(&name("read")).unwrap();
    let mut read = held.open().unwrap();
    let to_write = spool.create_raw(name("write")).unwrap();
    let to_commit = spool.create_raw(name("commit")).unwrap();
    let mut listing = spool.ready().unwrap();

    let writer = spool.create_raw(name("a")).unwrap().write(b"one").unwrap();
    fail_in(&fs, SYNC_READY);
    assert!(matches!(writer.commit(), Err(Error::Io(_))));

    let stopped = |error: Option<Error>| assert!(matches!(error, Some(Error::Stopped)));
    let before = live(&fs);
    stopped(listing.next().and_then(Result::err));
    stopped(spool.create_raw(name("b")).err());
    stopped(spool.ready().err());
    stopped(spool.take(&name("a")).err());
    stopped(spool.used_bytes().err());
    stopped(to_write.write(b"x").err());
    stopped(to_commit.commit().err());
    stopped(taken.remove().err());
    assert!(read.read(&mut [0; 1]).is_err());
    drop(read);
    drop(held);
    assert_eq!(live(&fs), before);

    drop(listing);
    drop(spool);
    let (spool, found) = open(&fs, PLENTY).unwrap();
    assert_eq!(found.removed, 2);
    assert_eq!(listed(&spool), ["a", "read", "taken"].map(name).into());
}

/// SCR-090: no `250`, and the record can be delivered all the same.
#[test]
fn fr_3_a_failed_sync_of_tmp_after_the_rename_is_no_success_and_stops_the_spool() {
    for fault in [Fault::ErrorBefore, Fault::ErrorAfter] {
        let (fs, spool) = empty_spool(PLENTY);
        let writer = spool.create_raw(name("a")).unwrap().write(b"one").unwrap();
        fs.fail(fs.operations() + SYNC_TMP, fault);
        assert!(matches!(writer.commit(), Err(Error::Io(_))));
        assert!(matches!(spool.used_bytes(), Err(Error::Stopped)));
        // The sync of `ready` came first: no power cut takes the record away.
        let place = (Dir::Ready, name("a").as_str().to_owned());
        let left = fs.all_crashes();
        assert!(left.iter().all(|disk| disk.contains_key(&place)));
        drop(spool);
        let (spool, _) = open(&fs, PLENTY).unwrap();
        assert_eq!(listed(&spool), [name("a")].into());
    }
}

#[test]
fn a_record_that_could_not_be_removed_can_be_taken_again() {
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
fn a_removal_that_was_done_but_reports_an_error_stops_the_spool() {
    let (fs, spool) = empty_spool(PLENTY);
    store(&spool, "a", b"one").unwrap();
    let taken = spool.take(&name("a")).unwrap();
    fs.fail(fs.operations(), Fault::ErrorAfter);
    assert!(matches!(taken.remove(), Err(Error::Io(_))));
    assert!(matches!(spool.used_bytes(), Err(Error::Stopped)));

    drop(spool);
    let (spool, _) = open(&fs, PLENTY).unwrap();
    assert_eq!(spool.used_bytes().unwrap(), 0);
}

#[test]
fn a_look_that_fails_after_a_failed_removal_stops_the_spool() {
    let (fs, spool) = empty_spool(PLENTY);
    store(&spool, "a", b"one").unwrap();
    let taken = spool.take(&name("a")).unwrap();
    fail_in(&fs, 0);
    fail_in(&fs, 1);
    assert!(matches!(taken.remove(), Err(Error::Io(_))));
    assert!(matches!(spool.used_bytes(), Err(Error::Stopped)));

    drop(spool);
    let (spool, _) = open(&fs, PLENTY).unwrap();
    assert_eq!(listed(&spool), [name("a")].into());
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
    let writer = spool.create_raw(name("a")).unwrap().write(b"one").unwrap();
    fail_in(&fs, 0);
    // "No room" alone would hide that the removal failed.
    assert!(matches!(writer.write(b"two"), Err(Error::Io(_))));
    assert_eq!(spool.used_bytes().unwrap(), 3);
    assert!(matches!(spool.create_raw(name("a")), Err(Error::NameTaken)));
}

#[test]
fn a_dropped_writer_that_cannot_be_cleaned_up_stops_the_spool() {
    let (fs, spool) = empty_spool(PLENTY);
    let writer = spool.create_raw(name("a")).unwrap();
    fail_in(&fs, 0);
    drop(writer);
    assert!(matches!(spool.used_bytes(), Err(Error::Stopped)));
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
