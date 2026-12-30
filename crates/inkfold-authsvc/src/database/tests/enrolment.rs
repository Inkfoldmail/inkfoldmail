//! Task card T22f: the first record of an account with its device, a further device, and a recovery.

use super::client::{NEW_PASSWORD, PASSWORD, Vault, first_record};
use super::*;

const NEW_ACCOUNT: AccountId = AccountId([6; 16]);
const NEW_PHONE: DeviceId = DeviceId([7; 16]);
const NEXT_PHONE: DeviceId = DeviceId([8; 16]);
const WORDS: [u8; 32] = [0xc1; 32];
const OTHER_WORDS: [u8; 32] = [0xc2; 32];
const BODY: [u8; 32] = [0xd1; 32];
const OTHER_BODY: [u8; 32] = [0xd2; 32];

fn key(account: AccountId, pubkey: [u8; 32]) -> DeviceKey {
    DeviceKey { account, pubkey }
}

/// `ACCOUNT` is enrolled with `PHONE`; it has a `LAPTOP` too, and `STRANGER` is another enrolled account's.
fn enrolled() -> (Dir, AuthDb, Vault) {
    let dir = Dir::new();
    AuthDb::create(&dir.file(), NOW).unwrap();
    let mut db = dir.open();
    let vault = Vault::new();
    let record = vault.record(PASSWORD);
    for (device, account, words) in [
        (PHONE, ACCOUNT, WORDS),
        (STRANGER, OTHER_ACCOUNT, OTHER_WORDS),
    ] {
        let done = db.enrol(device, &key(account, KEY), &record, &words);
        assert_eq!(done, Ok(Enrolled::Done));
    }
    db.add_device(LAPTOP, &key(ACCOUNT, KEY)).unwrap();
    (dir, db, vault)
}

fn latest_of(db: &AuthDb, words: &[u8; 32]) -> Option<(DeviceId, [u8; 32])> {
    let found = db.find_recovery(words).unwrap().unwrap();
    found.latest.map(|it| (it.device, it.body_sha256))
}

fn row_of(table: &str, account: AccountId, conn: &Connection) -> i64 {
    let sql = format!("SELECT count(*) FROM {table} WHERE account_uuid=?1");
    conn.query_row(&sql, [account.0], |row| row.get(0)).unwrap()
}

// --- Enrolment ---

#[test]
fn an_enrolment_stores_the_record_the_recovery_key_and_the_device_and_a_login_works() {
    let (_dir, mut db, mut vault) = enrolled();
    let found = db.find_recovery(&WORDS).unwrap().unwrap();
    assert!(found.account == ACCOUNT && found.latest.is_none());
    assert!(db.find_recovery(&[0xc9; 32]).unwrap().is_none());
    let device = db.find_device(PHONE).unwrap().unwrap();
    assert!(device == key(ACCOUNT, KEY));
    vault.log_in(&mut db, PHONE, PASSWORD);
}

#[test]
fn an_enrolment_again_is_done_and_one_with_any_other_field_is_refused() {
    let (_dir, mut db, vault) = enrolled();
    let (record, other_record) = (vault.record(PASSWORD), vault.record(PASSWORD));
    let first = key(NEW_ACCOUNT, KEY);
    for _ in 0..2 {
        let done = db.enrol(NEW_PHONE, &first, &record, &BODY);
        assert_eq!(done, Ok(Enrolled::Done));
        assert_eq!(row_of("credential", NEW_ACCOUNT, &db.conn), 1);
    }
    let before = content(&db.conn);
    let nobody = AccountId([9; 16]);
    let other_key = [9; 32];
    for (field, device, key, record, words) in [
        ("account", NEW_PHONE, key(nobody, KEY), &record, BODY),
        ("device", NEXT_PHONE, key(NEW_ACCOUNT, KEY), &record, BODY),
        (
            "pubkey",
            NEW_PHONE,
            key(NEW_ACCOUNT, other_key),
            &record,
            BODY,
        ),
        (
            "record",
            NEW_PHONE,
            key(NEW_ACCOUNT, KEY),
            &other_record,
            BODY,
        ),
        (
            "recovery",
            NEW_PHONE,
            key(NEW_ACCOUNT, KEY),
            &record,
            OTHER_BODY,
        ),
        (
            "recovery of another",
            NEW_PHONE,
            key(NEW_ACCOUNT, KEY),
            &record,
            WORDS,
        ),
        // A new account may take neither the words nor the device of another.
        ("taken words", NEXT_PHONE, key(nobody, KEY), &record, WORDS),
        ("taken device", PHONE, key(nobody, KEY), &record, OTHER_BODY),
    ] {
        let answer = db.enrol(device, &key, record, &words);
        assert_eq!(answer, Ok(Enrolled::AlreadyStored), "{field}");
        assert_eq!(content(&db.conn), before, "{field}");
    }
}

// --- A further device ---

#[test]
fn a_further_device_again_is_done_and_keeps_its_tokens_and_other_content_is_refused() {
    let (_dir, mut db, _) = enrolled();
    tokens_without_login(&mut db, LAPTOP, NOW).unwrap();
    let before = content(&db.conn);
    assert_eq!(db.add_device(LAPTOP, &key(ACCOUNT, KEY)), Ok(()));
    assert_eq!(content(&db.conn), before);
    for other in [key(ACCOUNT, [9; 32]), key(OTHER_ACCOUNT, KEY)] {
        assert_eq!(db.add_device(LAPTOP, &other), Err(Error::DeviceExists));
        assert_eq!(content(&db.conn), before);
    }
}

// --- Recovery ---

#[test]
fn a_recovery_sets_the_password_adds_the_device_and_ends_the_tokens_of_that_account_only() {
    let (_dir, mut db, mut vault) = enrolled();
    for device in [PHONE, LAPTOP, STRANGER] {
        let first = tokens_without_login(&mut db, device, NOW).unwrap();
        // One *spent*, one *replaced*, one *newest*.
        let second = pair(db.refresh(device, &hash(&first.refresh_token), NOW));
        pair(db.refresh(device, &hash(&second.refresh_token), NOW));
    }
    let of_others = |db: &AuthDb| -> Vec<String> {
        let mut rows = content(&db.conn);
        let stranger = format!("{:?}", rusqlite::types::ValueRef::Blob(&STRANGER.0));
        let other = format!("{:?}", rusqlite::types::ValueRef::Blob(&OTHER_ACCOUNT.0));
        rows.retain(|row| row.contains(&stranger) || row.contains(&other));
        rows
    };
    let others = of_others(&db);
    // The record, the recovery key, the device, three refresh tokens and the access tokens.
    assert!(others.len() >= 7, "{}", others.len());
    let old_login = vault.logged_in(&db, PHONE, PASSWORD);

    let record = vault.record(NEW_PASSWORD);
    let done = db.recover(NEW_PHONE, &key(ACCOUNT, [9; 32]), &record, &BODY);
    assert_eq!(done, Ok(Recovered::Done));

    assert_eq!(of_others(&db), others);
    assert_eq!(count(&db.conn, "refresh_token"), 3);
    let sql = "SELECT count(*) FROM access_token WHERE device_id<>?1";
    let access = db.conn.query_row(sql, [STRANGER.0], |row| row.get(0));
    assert_eq!(access, Ok(0));
    assert_eq!(
        db.record(ACCOUNT).unwrap().unwrap()[..],
        record.as_bytes()[..]
    );
    assert!(db.find_device(NEW_PHONE).unwrap().unwrap() == key(ACCOUNT, [9; 32]));
    // The old devices stay known, so that each can be told that it is revoked.
    assert!(db.find_device(PHONE).unwrap().is_some());
    let found = db.find_recovery(&WORDS).unwrap().unwrap();
    assert_eq!(found.account, ACCOUNT);
    assert_eq!(latest_of(&db, &WORDS), Some((NEW_PHONE, BODY)));
    assert_eq!(latest_of(&db, &OTHER_WORDS), None);
    assert!(db.login(old_login, NOW).unwrap().is_none());
    vault.log_in(&mut db, NEW_PHONE, NEW_PASSWORD);
}

/// SCR-071, decision 6: an old body must not bring the former password back or end the tokens.
#[test]
fn an_old_recovery_after_a_password_change_changes_nothing() {
    let (_dir, mut db, mut vault) = enrolled();
    let recovered = vault.record(PASSWORD);
    let new_phone = key(ACCOUNT, KEY);
    let done = db.recover(NEW_PHONE, &new_phone, &recovered, &BODY);
    assert_eq!(done, Ok(Recovered::Done));
    let tokens = vault.log_in(&mut db, NEW_PHONE, PASSWORD);
    let record = vault.record(NEW_PASSWORD);
    let access = hash(&tokens.access_token);
    let change = db.change_password(&access, &record, NOW);
    assert_eq!(change, Ok(PasswordChange::Stored));
    assert_eq!(latest_of(&db, &WORDS), Some((NEW_PHONE, BODY)));

    let before = content(&db.conn);
    let again = db.recover(NEW_PHONE, &new_phone, &recovered, &BODY);
    assert_eq!(again, Ok(Recovered::Done));
    assert_eq!(content(&db.conn), before);
    assert!(db.find_access(&access, NOW).unwrap().is_some());
    vault.log_in(&mut db, NEW_PHONE, NEW_PASSWORD);
}

#[test]
fn a_recovery_with_a_known_device_is_refused() {
    let (_dir, mut db, vault) = enrolled();
    let record = vault.record(NEW_PASSWORD);
    let mine = key(ACCOUNT, KEY);
    for (device, body) in [(NEW_PHONE, BODY), (NEXT_PHONE, OTHER_BODY)] {
        let done = db.recover(device, &mine, &record, &body);
        assert_eq!(done, Ok(Recovered::Done));
    }
    tokens_without_login(&mut db, NEXT_PHONE, NOW).unwrap();
    let before = content(&db.conn);
    for (why, device, body) in [
        ("the latest with another hash", NEXT_PHONE, BODY),
        ("an earlier recovery", NEW_PHONE, BODY),
        (
            "an earlier device with the latest hash",
            NEW_PHONE,
            OTHER_BODY,
        ),
        ("from the enrolment", PHONE, [0xd3; 32]),
        ("from add_device", LAPTOP, [0xd3; 32]),
        ("of another account", STRANGER, [0xd3; 32]),
    ] {
        let answer = db.recover(device, &mine, &record, &body);
        assert_eq!(answer, Ok(Recovered::AlreadyStored), "{why}");
        assert_eq!(content(&db.conn), before, "{why}");
    }
}

/// The account is asked for first, so a known device makes no difference.
#[test]
fn a_recovery_without_an_account_or_its_recovery_key_is_unknown() {
    let (_dir, mut db) = new_database();
    let vault = Vault::new();
    // A record and no recovery key.
    first_record(&db, &vault);
    let record = vault.record(NEW_PASSWORD);
    let before = content(&db.conn);
    for account in [ACCOUNT, NEW_ACCOUNT] {
        for device in [NEW_PHONE, PHONE] {
            let answer = db.recover(device, &key(account, KEY), &record, &BODY);
            assert_eq!(answer, Ok(Recovered::UnknownAccount));
            assert_eq!(content(&db.conn), before);
        }
    }
}

/// The table ties the device of the latest recovery to nothing, and has no rule for the length of an account.
#[test]
fn what_the_table_does_not_check_is_checked_here() {
    let (_dir, mut db, vault) = enrolled();
    let record = vault.record(NEW_PASSWORD);
    let mine = key(ACCOUNT, KEY);
    let done = db.recover(NEW_PHONE, &mine, &record, &BODY);
    assert_eq!(done, Ok(Recovered::Done));
    for sql in [
        "UPDATE device_key SET account_uuid=x'05050505050505050505050505050505' WHERE device_id=?1",
        "DELETE FROM device_key WHERE device_id=?1",
    ] {
        db.conn.execute(sql, [NEW_PHONE.0]).unwrap();
        let before = content(&db.conn);
        let again = db.recover(NEW_PHONE, &mine, &record, &BODY);
        assert_eq!(again, Err(Error::Damaged), "{sql}");
        assert_eq!(content(&db.conn), before);
    }

    db.conn.pragma_update(None, "foreign_keys", false).unwrap();
    let short = "UPDATE recovery_key SET account_uuid=x'01' WHERE pubkey=?1";
    db.conn.execute(short, [WORDS]).unwrap();
    assert!(db.find_recovery(&WORDS).is_err());
}

// --- What a removed account leaves ---

#[test]
fn only_the_rows_of_unknown_accounts_are_deleted() {
    let (_dir, mut db, vault) = enrolled();
    // One account more, of which there is a device and no record.
    db.add_device(NEW_PHONE, &key(NEW_ACCOUNT, KEY)).unwrap();
    for device in [PHONE, LAPTOP] {
        tokens_without_login(&mut db, device, NOW).unwrap();
    }
    let known = content(&db.conn);
    db.forget_accounts_except(&[ACCOUNT, OTHER_ACCOUNT, NEW_ACCOUNT])
        .unwrap();
    assert_eq!(content(&db.conn), known);

    tokens_without_login(&mut db, STRANGER, NOW).unwrap();
    tokens_without_login(&mut db, NEW_PHONE, NOW).unwrap();
    for _ in 0..2 {
        // An account that is known here and has no rows is no error.
        db.forget_accounts_except(&[ACCOUNT, AccountId([9; 16])])
            .unwrap();
        let tables = ["credential", "recovery_key", "device_key"];
        assert_eq!(tables.map(|table| count(&db.conn, table)), [1, 1, 2]);
        let tables = ["refresh_token", "access_token"];
        assert_eq!(tables.map(|table| count(&db.conn, table)), [2, 2]);
        // Every row that is left is one of those from before.
        assert!(content(&db.conn).iter().all(|row| known.contains(row)));
    }
    // The old words lead nowhere.
    assert!(db.find_recovery(&OTHER_WORDS).unwrap().is_none());
    let record = vault.record(NEW_PASSWORD);
    let answer = db.recover(NEXT_PHONE, &key(OTHER_ACCOUNT, KEY), &record, &BODY);
    assert_eq!(answer, Ok(Recovered::UnknownAccount));

    db.forget_accounts_except(&[]).unwrap();
    assert_eq!(content(&db.conn), Vec::<String>::new());
}

#[test]
fn an_unknown_account_without_a_device_is_deleted_too() {
    let (_dir, mut db, _) = enrolled();
    let sql = "DELETE FROM device_key WHERE device_id=?1";
    db.conn.execute(sql, [STRANGER.0]).unwrap();
    let rows = |db: &AuthDb| {
        ["credential", "recovery_key"].map(|table| row_of(table, OTHER_ACCOUNT, &db.conn))
    };
    let before = content(&db.conn);
    db.forget_accounts_except(&[ACCOUNT, OTHER_ACCOUNT])
        .unwrap();
    assert_eq!(content(&db.conn), before);
    assert_eq!(rows(&db), [1, 1]);
    db.forget_accounts_except(&[ACCOUNT]).unwrap();
    assert_eq!(rows(&db), [0, 0]);
}
