//! On a real `system.db`, with records that the test writes. Test values only.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::{env, fs};

use inkfold_signed::ed25519::{self, SigningKey};
use inkfold_signed::fields::{self, Value};
use inkfold_signed::labels::SUBMISSION_KEY_SIG;
use inkfold_tenancy::open_database;
use sha2::{Digest, Sha256};

use super::*;

const SEED: [u8; 32] = [5; 32];
const NEW_SEED: [u8; 32] = [6; 32];
const INSTALL: [u8; 16] = [0x11; 16];
const FROM: u64 = 1_798_502_400;
pub(in crate::outbox) const KEPT: u64 = 1_814_400;

struct Home {
    dir: PathBuf,
    system: Arc<SystemDb>,
    keys: SubmissionKeys,
}

impl Drop for Home {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.dir).ok();
    }
}

impl Home {
    /// With the seal keys of epochs 1 and 2, and no kept record.
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let name = format!(
            "inkfold-keys-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        );
        let dir = env::temp_dir().join(name);
        fs::remove_dir_all(&dir).ok();
        fs::create_dir(&dir).unwrap();
        let system = Arc::new(SystemDb::create(&dir.join("system.db"), 1_800_000_000).unwrap());
        let keys = keys(Arc::clone(&system));
        Self { dir, system, keys }
    }

    fn keep(&self, record: &[u8]) {
        self.system.add_submission_key(record).unwrap();
    }

    fn end(&self, key: u8) -> Result<Option<u64>, ()> {
        self.keys.end(Sha256::digest([key; 1_216]).into())
    }
}

/// The record of the key whose 1,216 bytes are all `key`, valid from `not_before`.
fn record(key: u8, not_before: u64, epoch: u32, seed: &[u8; 32], install: [u8; 16]) -> Vec<u8> {
    let key = [key; 1_216];
    let public = [Value::Bytes(&[0, 2]), Value::Bytes(&key)];
    let mut record = Vec::new();
    fields::write(
        SUBMISSION_KEY_SIG,
        &[
            Value::Structure(&public),
            Value::U64(not_before),
            Value::U64(not_before + 691_200),
            Value::U32(epoch),
            Value::Id(&install),
        ],
        &mut record,
    );
    let signature = ed25519::sign(SUBMISSION_KEY_SIG, &SigningKey::from_seed(seed), &record);
    record.extend_from_slice(&signature.unwrap());
    record
}

pub(in crate::outbox) fn keys(system: Arc<SystemDb>) -> SubmissionKeys {
    let public = |seed| SigningKey::from_seed(seed).public_half();
    let seal = SealKeys::new(&[(1, public(&SEED)), (2, public(&NEW_SEED))]).unwrap();
    SubmissionKeys::new(system, seal, INSTALL)
}

pub(in crate::outbox) fn good(key: u8, not_before: u64) -> Vec<u8> {
    record(key, not_before, 1, &SEED, INSTALL)
}

#[test]
fn each_kept_key_is_found_by_its_id() {
    let home = Home::new();
    assert_eq!(home.end(1), Ok(None));
    home.keep(&good(1, FROM));
    home.keep(&record(2, FROM + 7, 2, &NEW_SEED, INSTALL));
    assert_eq!(home.end(1), Ok(Some(FROM + KEPT)));
    assert_eq!(home.end(2), Ok(Some(FROM + 7 + KEPT)));
    assert_eq!(home.end(3), Ok(None));
}

#[test]
fn an_unknown_id_beside_a_record_that_does_not_hold_is_not_called_unknown() {
    let unlisted = [7; 32];
    for bad in [
        b"no record".to_vec(),
        record(3, FROM, 1, &unlisted, INSTALL),
        record(3, FROM, 1, &SEED, [0x22; 16]),
    ] {
        // Before and after the good one, which is found either way.
        for bad_is_newer in [false, true] {
            let home = Home::new();
            let mut kept = [good(1, FROM), bad.clone()];
            if !bad_is_newer {
                kept.reverse();
            }
            for record in &kept {
                home.keep(record);
            }
            assert_eq!(home.end(1), Ok(Some(FROM + KEPT)));
            assert_eq!(home.end(3), Err(()));
        }
    }
}

#[test]
fn of_two_records_of_one_key_the_newest_that_holds_counts() {
    let home = Home::new();
    home.keep(&good(1, FROM));
    home.keep(&good(1, FROM + 100));
    assert_eq!(home.end(1), Ok(Some(FROM + 100 + KEPT)));
    home.keep(&record(1, FROM + 200, 1, &SEED, [0x22; 16]));
    assert_eq!(home.end(1), Ok(Some(FROM + 100 + KEPT)));
}

#[test]
fn a_database_that_cannot_be_read_is_not_an_unknown_key() {
    let home = Home::new();
    home.keep(&good(1, FROM));
    open_database(&home.dir.join("system.db"))
        .unwrap()
        .execute_batch("DROP TABLE submission_key")
        .unwrap();
    assert_eq!(home.end(1), Err(()));
}

#[test]
fn a_refused_record_leaves_the_kept_records_and_unknown_ids_alone() {
    let home = Home::new();
    let kept = good(1, FROM);
    home.keep(&kept);
    let now = FROM + KEPT;
    let mut changed = good(2, now);
    changed[submission_key::LEN - 1] ^= 1;
    for bad in [
        changed,
        record(2, now, 1, &SEED, [0x22; 16]),
        record(2, now, 1, &[7; 32], INSTALL),
    ] {
        assert_eq!(home.keys.keep(&bad, now), (Kept::Refused, 0));
        assert_eq!(
            home.system.submission_keys().unwrap(),
            std::slice::from_ref(&kept)
        );
        assert_eq!(home.end(2), Ok(None));
    }
}

#[test]
fn all_kept_records_are_compared_for_duplicates() {
    let home = Home::new();
    let first = good(1, FROM);
    // The same key ID with a different signed end is a distinct record.
    let second = good(1, FROM + 1);
    assert_eq!(home.keys.keep(&first, FROM), (Kept::Added, 0));
    assert_eq!(home.keys.keep(&first, FROM), (Kept::Known, 0));
    assert_eq!(
        home.system.submission_keys().unwrap(),
        std::slice::from_ref(&first)
    );
    assert_eq!(home.keys.keep(&second, FROM), (Kept::Added, 0));
    for _ in 0..10 {
        assert_eq!(home.keys.keep(&first, FROM), (Kept::Known, 0));
        assert_eq!(home.keys.keep(&second, FROM), (Kept::Known, 0));
    }
    assert_eq!(home.system.submission_keys().unwrap(), [second, first]);
    assert_eq!(home.end(1), Ok(Some(FROM + KEPT + 1)));
}

#[test]
fn a_full_store_keeps_every_live_record_and_can_take_more_after_an_end() {
    assert_eq!(MOST_KEPT, 8);
    let home = Home::new();
    let cap = u8::try_from(MOST_KEPT).unwrap();
    for key in 0..cap {
        let signed = good(key, FROM + u64::from(key));
        assert_eq!(home.keys.keep(&signed, FROM), (Kept::Added, 0));
    }
    let before = home.system.submission_keys().unwrap();
    let next = good(cap, FROM + u64::from(cap));
    assert_eq!(home.keys.keep(&next, FROM + KEPT - 1), (Kept::Full, 0));
    assert_eq!(home.keys.keep(&good(0, FROM), FROM), (Kept::Known, 0));
    assert_eq!(home.system.submission_keys().unwrap(), before);
    for key in 0..cap {
        assert_eq!(home.end(key), Ok(Some(FROM + KEPT + u64::from(key))));
    }
    assert_eq!(home.keys.keep(&next, FROM + KEPT), (Kept::Added, 0));
    assert_eq!(home.system.submission_keys().unwrap().len(), MOST_KEPT);
    assert_eq!(home.end(0), Ok(None));
    assert_eq!(home.end(cap), Ok(Some(FROM + KEPT + u64::from(cap))));
}

#[test]
fn unreadable_records_stay_and_fill_places_at_and_above_the_cap() {
    let home = Home::new();
    let cap = u8::try_from(MOST_KEPT).unwrap();
    let no_longer_configured = record(0, FROM, 3, &[7; 32], INSTALL);
    home.keep(&no_longer_configured);
    for key in 1..cap {
        home.keep(&good(key, FROM + 1));
    }
    let next = good(cap, FROM + 1);
    for count in [MOST_KEPT, MOST_KEPT + 1] {
        let before = home.system.submission_keys().unwrap();
        assert_eq!(before.len(), count);
        assert_eq!(home.keys.keep(&next, FROM + KEPT), (Kept::Full, 1));
        assert_eq!(home.system.submission_keys().unwrap(), before);
        assert_eq!(home.end(0), Err(()));
        if count == MOST_KEPT {
            home.keep(&good(cap + 1, FROM + 1));
        }
    }
}

#[test]
fn an_incoming_record_can_be_kept_through_the_second_before_it_ends() {
    let home = Home::new();
    let signed = good(1, FROM);
    let ended = good(2, FROM - 1);
    home.keep(&ended);
    for now in [FROM + KEPT, FROM + KEPT + 1] {
        assert_eq!(home.keys.keep(&signed, now), (Kept::Ended, 0));
        assert_eq!(
            home.system.submission_keys().unwrap(),
            std::slice::from_ref(&ended)
        );
    }
    assert_eq!(home.keys.keep(&signed, FROM + KEPT - 1), (Kept::Added, 0));
    assert_eq!(home.system.submission_keys().unwrap(), [signed]);
}

#[test]
fn the_sweep_removes_only_records_that_pass_and_have_ended() {
    let home = Home::new();
    let live = [good(3, FROM + 2), good(2, FROM + 1)];
    home.keep(&good(1, FROM));
    for record in live.iter().rev() {
        home.keep(record);
    }
    assert_eq!(home.keys.sweep(FROM + KEPT), (Ok(()), 0));
    assert_eq!(home.system.submission_keys().unwrap(), live);
    assert_eq!(home.end(1), Ok(None));

    // The vault once used this seal key and its configuration no longer has it.
    let unreadable = record(4, FROM, 3, &[7; 32], INSTALL);
    home.keep(&unreadable);
    assert_eq!(home.keys.sweep(FROM + KEPT + 1), (Ok(()), 1));
    assert_eq!(
        home.system.submission_keys().unwrap(),
        [unreadable, good(3, FROM + 2)]
    );
    assert_eq!(home.end(4), Err(()));
}

#[test]
fn a_failed_sweep_read_or_delete_does_not_admit_the_new_record() {
    let home = Home::new();
    let db = open_database(&home.dir.join("system.db")).unwrap();
    let incoming = good(4, FROM + KEPT);
    let first = good(1, FROM);
    let second = good(2, FROM);
    home.keep(&first);
    home.keep(&second);
    db.execute_batch(
        "CREATE TRIGGER fail_delete BEFORE DELETE ON submission_key WHEN OLD.seq = 2
         BEGIN SELECT RAISE(ABORT, 'test'); END",
    )
    .unwrap();
    assert_eq!(
        home.keys.keep(&incoming, FROM + KEPT),
        (Kept::NotWritten, 0)
    );
    assert_eq!(home.system.submission_keys().unwrap(), [second, first]);

    db.execute_batch("ALTER TABLE submission_key RENAME TO test_saved")
        .unwrap();
    assert_eq!(
        home.keys.keep(&incoming, FROM + KEPT),
        (Kept::NotWritten, 0)
    );
    assert_eq!(
        db.query_row("SELECT count(*) FROM test_saved", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        2
    );
}

#[test]
fn a_failed_insert_leaves_the_live_rows_and_the_completed_sweep() {
    let home = Home::new();
    let live = good(2, FROM + 1);
    home.keep(&good(1, FROM));
    home.keep(&live);
    open_database(&home.dir.join("system.db"))
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER fail_insert BEFORE INSERT ON submission_key
             BEGIN SELECT RAISE(ABORT, 'test'); END",
        )
        .unwrap();
    assert_eq!(
        home.keys.keep(&good(3, FROM + 1), FROM + KEPT),
        (Kept::NotWritten, 0)
    );
    assert_eq!(home.system.submission_keys().unwrap(), [live]);
}

#[test]
fn a_failed_list_after_the_sweep_does_not_admit_the_new_record() {
    let home = Home::new();
    let db = open_database(&home.dir.join("system.db")).unwrap();
    let live = good(2, FROM + 1);
    home.keep(&good(1, FROM));
    home.keep(&live);
    // Simulate a damaged row becoming visible after the sweep, before the duplicate and cap checks.
    db.execute_batch(
        "CREATE TRIGGER bad_list AFTER DELETE ON submission_key
         BEGIN INSERT INTO submission_key(signed) VALUES('wrong column type'); END",
    )
    .unwrap();
    assert_eq!(
        home.keys.keep(&good(3, FROM + 1), FROM + KEPT),
        (Kept::NotWritten, 0)
    );
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM submission_key WHERE typeof(signed) = 'text'",
            [],
            |r| r.get::<_, i64>(0),
        )
        .unwrap(),
        1
    );
    let only_blob: Vec<u8> = db
        .query_row(
            "SELECT signed FROM submission_key WHERE typeof(signed) = 'blob'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(only_blob, live);
    assert_eq!(
        db.query_row("SELECT count(*) FROM submission_key", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        2
    );
}
