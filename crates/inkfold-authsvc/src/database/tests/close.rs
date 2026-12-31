//! Task card T30c: the closing of `auth.db` after a restore (SCR-078, R2; tests 4 and 5).

use std::os::unix::fs::symlink;
use std::os::unix::process::ExitStatusExt;
use std::process::Command;
use std::sync::atomic::AtomicUsize;

use super::client::{NEW_PASSWORD, PASSWORD, Vault};
use super::*;
use crate::login::{Refusal, password_finish};

const WORDS: [u8; 32] = [0xc1; 32];
const BODY: [u8; 32] = [0xd1; 32];
const NEW_PHONE: DeviceId = DeviceId([7; 16]);
const NEXT_PHONE: DeviceId = DeviceId([8; 16]);

fn key(account: AccountId) -> DeviceKey {
    DeviceKey {
        account,
        pubkey: KEY,
    }
}

fn mark(dir: &Dir) -> AuthAfterRestore {
    fs::write(dir.0.join("closing"), "").unwrap();
    AuthAfterRestore::found(&dir.0).unwrap().unwrap()
}

/// `ACCOUNT` is enrolled with `PHONE`, which has a *spent*, a *replaced* and a *newest* token; another account
/// has a record and a token too.
fn enrolled() -> (Dir, AuthDb, Vault) {
    let dir = Dir::new();
    AuthDb::create(&dir.file(), NOW).unwrap();
    let mut db = dir.open();
    let vault = Vault::new();
    let record = vault.record(PASSWORD);
    let done = db.enrol(PHONE, &key(ACCOUNT), &record, &WORDS);
    assert_eq!(done, Ok(Enrolled::Done));
    let done = db.enrol(STRANGER, &key(OTHER_ACCOUNT), &record, &BODY);
    assert_eq!(done, Ok(Enrolled::Done));
    let first = tokens_without_login(&mut db, PHONE, NOW).unwrap();
    let second = pair(db.refresh(PHONE, &hash(&first.refresh_token), NOW));
    pair(db.refresh(PHONE, &hash(&second.refresh_token), NOW));
    tokens_without_login(&mut db, STRANGER, NOW).unwrap();
    (dir, db, vault)
}

fn rows_of(db: &AuthDb, table: &str) -> Vec<String> {
    let mut rows = content(&db.conn);
    rows.retain(|row| row.starts_with(table));
    rows
}

fn assert_closed(db: &AuthDb) {
    assert_eq!(count(&db.conn, "refresh_token"), 0);
    assert_eq!(count(&db.conn, "access_token"), 0);
    let sql = "SELECT count(*) FROM credential WHERE record=zeroblob(192)";
    let closed: i64 = db.conn.query_row(sql, [], |row| row.get(0)).unwrap();
    assert_eq!((closed, count(&db.conn, "credential")), (2, 2));
    for account in [ACCOUNT, OTHER_ACCOUNT] {
        assert!(db.record(account).unwrap().is_none());
    }
}

#[test]
fn a_closing_ends_every_token_and_record_and_keeps_the_keys() {
    let (dir, mut db, _) = enrolled();
    let kept = |db: &AuthDb| (rows_of(db, "recovery_key"), rows_of(db, "device_key"));
    let before = kept(&db);
    assert_eq!((before.0.len(), before.1.len()), (2, 2));
    // The first and the last end that a row can have, in both tables.
    let rows = "INSERT INTO refresh_token VALUES(?1, ?2, 'spent', 0, ?3)";
    let access = "INSERT INTO access_token VALUES(?1, ?2, ?1, ?4, 'refresh', ?3)";
    for (n, end) in [(0xee_u8, i64::MAX), (0xef, -5)] {
        let row = params![[n; 32], PHONE.0, end];
        db.conn.execute(rows, row).unwrap();
        let row = params![[n; 32], PHONE.0, end, JKT];
        db.conn.execute(access, row).unwrap();
    }
    let mark = mark(&dir);

    db.close_all(&mark).unwrap();
    assert_closed(&db);
    assert_eq!(kept(&db), before);
    // The closing leaves the mark: `finish` alone removes it, and nothing else.
    assert!(dir.0.join("closing").is_file());
    let after = content(&db.conn);
    db.close_all(&mark).unwrap();
    assert_eq!(content(&db.conn), after);
    mark.finish().unwrap();
    assert!(!dir.0.join("closing").exists());
    assert!(dir.file().is_file());
}

/// A closed record is no damaged one: the login takes the path of a wrong password, and `vault-auth` counts
/// nothing.
#[test]
fn only_192_zero_bytes_are_a_closed_record() {
    let (_dir, db, _) = enrolled();
    let mut almost = [0; 192];
    almost[191] = 1;
    let row = params![ACCOUNT.0, almost.as_slice()];
    db.conn.execute(sql::REPLACE_RECORD, row).unwrap();
    assert_eq!(db.record(ACCOUNT).unwrap().unwrap()[..], almost);
}

#[test]
fn the_old_password_fails_like_a_wrong_one() {
    let (dir, mut db, mut vault) = enrolled();
    assert_eq!(vault.attempt(&db, PHONE, b"wrong"), (false, false));
    assert_eq!(vault.attempt(&db, PHONE, PASSWORD), (true, false));
    let started_before = vault.logged_in(&db, PHONE, PASSWORD);

    db.close_all(&mark(&dir)).unwrap();
    assert_eq!(vault.attempt(&db, PHONE, PASSWORD), (false, false));
    assert!(db.login(started_before, NOW).unwrap().is_none());
    assert_eq!(count(&db.conn, "access_token"), 0);
}

#[test]
fn an_enrolment_again_after_a_closing_is_already_stored() {
    let (dir, mut db, vault) = enrolled();
    let record = vault.record(PASSWORD);
    db.close_all(&mark(&dir)).unwrap();
    let before = content(&db.conn);
    let done = db.enrol(PHONE, &key(ACCOUNT), &record, &WORDS);
    assert_eq!(done, Ok(Enrolled::AlreadyStored));
    assert_eq!(content(&db.conn), before);
}

#[test]
fn the_recovery_words_bring_the_member_back_and_an_old_recovery_does_not() {
    let (dir, mut db, mut vault) = enrolled();
    let record = vault.record(PASSWORD);
    let recovered = db.recover(NEW_PHONE, &key(ACCOUNT), &record, &BODY);
    assert_eq!(recovered, Ok(Recovered::Done));
    db.close_all(&mark(&dir)).unwrap();

    // The body of the recovery before the closing, sent again.
    let again = db.recover(NEW_PHONE, &key(ACCOUNT), &record, &BODY);
    assert_eq!(again, Ok(Recovered::Done));
    assert!(db.record(ACCOUNT).unwrap().is_none());

    let record = vault.record(NEW_PASSWORD);
    let recovered = db.recover(NEXT_PHONE, &key(ACCOUNT), &record, &[0xd2; 32]);
    assert_eq!(recovered, Ok(Recovered::Done));
    vault.log_in(&mut db, NEXT_PHONE, NEW_PASSWORD);
}

/// The upload of a password change, of an enrolment and of a recovery all pass `password_finish`, which makes
/// the only `Record` there is. The two statements that write one refuse zeros on their own too.
#[test]
fn an_upload_of_zeros_is_never_written() {
    assert!(matches!(
        password_finish(&[0; 192]),
        Err(Refusal::Malformed)
    ));
    let (_dir, db, _) = enrolled();
    let before = content(&db.conn);
    let zeros = [0_u8; 192];
    let row = params![ACCOUNT.0, zeros.as_slice()];
    assert_eq!(db.conn.execute(sql::REPLACE_RECORD, row).unwrap(), 0);
    let row = params![[9_u8; 16], zeros.as_slice()];
    assert_eq!(db.conn.execute(sql::ADD_RECORD, row).unwrap(), 0);
    assert_eq!(content(&db.conn), before);
}

fn holds(dir: &Dir, name: &str, wanted: &[u8]) -> bool {
    let bytes = fs::read(dir.0.join(name)).unwrap_or_default();
    bytes.windows(wanted.len()).any(|found| found == wanted)
}

/// The files are read while the database is open: an open or a close would move the log by itself.
#[test]
fn the_old_record_is_not_in_the_file_or_its_log_after_a_closing() {
    let (dir, mut db, _) = enrolled();
    let marked = *b"canary-record-30";
    let record = marked.repeat(12);
    db.conn
        .execute(sql::REPLACE_RECORD, params![ACCOUNT.0, record])
        .unwrap();
    settle(&db.conn).unwrap();
    assert!(holds(&dir, "auth.db", &marked));

    db.close_all(&mark(&dir)).unwrap();
    for name in ["auth.db", "auth.db-wal"] {
        assert!(!holds(&dir, name, &marked), "{name}");
    }
}

#[test]
fn an_old_record_that_is_only_in_the_log_is_gone_after_a_closing() {
    let (dir, mut db, _) = enrolled();
    let marked = *b"canary-record-30";
    settle(&db.conn).unwrap();
    let row = params![ACCOUNT.0, marked.repeat(12)];
    db.conn.execute(sql::REPLACE_RECORD, row).unwrap();
    assert!(holds(&dir, "auth.db-wal", &marked));
    assert!(!holds(&dir, "auth.db", &marked));

    db.close_all(&mark(&dir)).unwrap();
    for name in ["auth.db", "auth.db-wal"] {
        assert!(!holds(&dir, name, &marked), "{name}");
    }
}

#[test]
fn a_log_that_another_reader_holds_is_an_error_and_the_mark_stays() {
    let (dir, mut db, _) = enrolled();
    let other = dir.open();
    let read = other.read().unwrap();
    assert_eq!(count(&read, "credential"), 2);
    let mark = mark(&dir);
    assert_eq!(db.close_all(&mark), Err(Error::Busy));
    assert!(dir.0.join("closing").is_file());
    drop(read);
    db.close_all(&mark).unwrap();
    assert_closed(&db);
}

#[test]
fn only_a_plain_file_is_a_mark() {
    let (dir, _db) = new_database();
    let closing = dir.0.join("closing");
    let found = |at: &std::path::Path| AuthAfterRestore::found(at).map(|mark| mark.is_some());
    assert!(!found(&dir.0).unwrap());

    fs::create_dir(&closing).unwrap();
    assert!(found(&dir.0).is_err());
    fs::remove_dir(&closing).unwrap();
    // A link to a plain file, and a dangling one.
    for target in [dir.file(), dir.0.join("nothing")] {
        symlink(target, &closing).unwrap();
        assert!(found(&dir.0).is_err());
        fs::remove_file(&closing).unwrap();
    }
    // A directory that is a file cannot be looked into: that is not "no mark".
    assert!(found(&dir.file()).is_err());

    fs::write(&closing, "").unwrap();
    let mark = AuthAfterRestore::found(&dir.0).unwrap().unwrap();
    assert!(closing.is_file());
    fs::remove_file(&closing).unwrap();
    assert!(mark.finish().is_err());
}

/// Tells a child where to work and at which step to stop, as `<step>:<directory>`.
const CHILD: &str = "AUTHSVC_CLOSE";
const TEST: &str = "database::tests::close::a_kill_at_any_step_of_a_closing_keeps_the_mark_and_the_next_one_ends_it";

static STEPS_LEFT: AtomicUsize = AtomicUsize::new(0);

fn stop_in_time() {
    if STEPS_LEFT.fetch_sub(1, Ordering::Relaxed) == 0 {
        std::process::abort();
    }
}

/// What `vault-auth` does at its start.
fn close(dir: &std::path::Path, db: &mut AuthDb) {
    let mark = AuthAfterRestore::found(dir).unwrap().unwrap();
    db.close_all(&mark).unwrap();
    mark.finish().unwrap();
}

#[test]
fn a_kill_at_any_step_of_a_closing_keeps_the_mark_and_the_next_one_ends_it() {
    if let Ok(task) = std::env::var(CHILD) {
        let (step, dir) = task.split_once(':').unwrap();
        let dir = PathBuf::from(dir);
        let mut db = AuthDb::open(&dir.join("auth.db"), RULES, NOW).unwrap();
        STEPS_LEFT.store(step.parse().unwrap(), Ordering::Relaxed);
        db.step = stop_in_time;
        return close(&dir, &mut db);
    }
    let mut committed = 0;
    for step in 0.. {
        let (dir, db, _) = enrolled();
        let old = content(&db.conn);
        drop(db);
        fs::write(dir.0.join("closing"), "").unwrap();
        let child = Command::new(std::env::current_exe().unwrap())
            .args([TEST, "--exact", "--nocapture"])
            .env(CHILD, format!("{step}:{}", dir.0.to_str().unwrap()))
            .output()
            .unwrap();
        if child.status.success() {
            assert!(String::from_utf8_lossy(&child.stdout).contains("1 passed"));
            // The begin, three writes and the commit.
            assert_eq!(step, 5);
            break;
        }
        assert_eq!(child.status.signal(), Some(6), "{child:?}");
        assert!(dir.0.join("closing").is_file(), "step {step}");

        let mut db = dir.open();
        if content(&db.conn) != old {
            assert_closed(&db);
            committed += 1;
        }
        close(&dir.0, &mut db);
        assert_closed(&db);
        assert!(!dir.0.join("closing").exists(), "step {step}");
    }
    assert_eq!(committed, 1);
}
