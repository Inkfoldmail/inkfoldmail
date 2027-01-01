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
const KEPT: u64 = 1_814_400;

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
        let public = |seed| SigningKey::from_seed(seed).public_half();
        let seal = SealKeys::new(&[(1, public(&SEED)), (2, public(&NEW_SEED))]).unwrap();
        let keys = SubmissionKeys::new(Arc::clone(&system), seal, INSTALL);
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

fn good(key: u8, not_before: u64) -> Vec<u8> {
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
