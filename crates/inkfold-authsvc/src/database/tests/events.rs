//! What an event does beyond the rules of T22b3: the keys, the records, the times and the clean-up.

use std::fmt::Debug;
use std::marker::PhantomData;

use super::client::{NEW_PASSWORD, PASSWORD, Vault, first_record};
use super::*;

/// One second more than SQLite can hold.
const TOO_LATE: u64 = 1 << 63;

fn with_record() -> (Dir, AuthDb, Vault) {
    let (dir, db) = new_database();
    let vault = Vault::new();
    first_record(&db, &vault);
    (dir, db, vault)
}

fn stored_record(db: &AuthDb) -> Vec<u8> {
    db.record(ACCOUNT).unwrap().unwrap().to_vec()
}

fn origin(db: &AuthDb, pair: &Pair) -> Option<Origin> {
    let found = db.find_access(&hash(&pair.access_token), NOW).unwrap();
    found.map(|access| access.origin)
}

// --- Login and password ---

#[test]
fn a_login_gives_tokens_for_the_stored_key() {
    let (_dir, mut db, mut vault) = with_record();
    let first = vault.log_in(&mut db, PHONE, PASSWORD);
    let found = db.find_access(&hash(&first.access_token), NOW);
    let found = found.unwrap().unwrap();
    assert!(found.account == ACCOUNT && found.device == PHONE);
    assert_eq!(found.jkt, JKT);
    assert_eq!(found.end, NOW + 900);
    assert_eq!(found.origin, Origin::Login);
    assert!(!found.first_use);

    // The second login ends the first, and leaves the other device alone.
    let laptop = vault.log_in(&mut db, LAPTOP, PASSWORD);
    vault.log_in(&mut db, PHONE, PASSWORD);
    assert_eq!(origin(&db, &first), None);
    assert_eq!(origin(&db, &laptop), Some(Origin::Login));
}

/// Deliverable 0. The change comes between the start of the login and the storing of its tokens.
#[test]
fn inv_4_a_password_change_during_a_login_gives_no_tokens() {
    let (_dir, mut db, mut vault) = with_record();
    let phone = vault.log_in(&mut db, PHONE, PASSWORD);
    let old = vault.logged_in(&db, LAPTOP, PASSWORD);
    let change = db.change_password(&hash(&phone.access_token), &vault.record(NEW_PASSWORD), NOW);
    assert_eq!(change, Ok(PasswordChange::Stored));
    let before = content(&db.conn);
    assert!(db.login(old, NOW).unwrap().is_none());
    assert_eq!(content(&db.conn), before);
    // The new password works.
    vault.log_in(&mut db, LAPTOP, NEW_PASSWORD);
}

/// The other order: the tokens are stored, and lose their origin to the change.
#[test]
fn a_password_change_after_a_login_takes_its_origin() {
    let (_dir, mut db, mut vault) = with_record();
    let phone = vault.log_in(&mut db, PHONE, PASSWORD);
    let laptop = vault.log_in(&mut db, LAPTOP, PASSWORD);
    let stranger = tokens_without_login(&mut db, STRANGER, NOW).unwrap();
    let new = vault.record(NEW_PASSWORD);
    let change = db.change_password(&hash(&phone.access_token), &new, NOW);
    assert_eq!(change, Ok(PasswordChange::Stored));
    assert_eq!(stored_record(&db), new.as_bytes());
    assert_eq!(origin(&db, &phone), Some(Origin::Refresh));
    assert_eq!(origin(&db, &laptop), Some(Origin::Refresh));
    assert_eq!(origin(&db, &stranger), Some(Origin::Login));

    // The other device cannot set one too, and neither can this one again.
    let other = vault.record(PASSWORD);
    for pair in [&laptop, &phone] {
        let second = db.change_password(&hash(&pair.access_token), &other, NOW);
        assert_eq!(second, Ok(PasswordChange::NotFromLogin));
    }
    assert_eq!(stored_record(&db), new.as_bytes());
    // The tokens live on.
    pair(db.refresh(LAPTOP, &hash(&laptop.refresh_token), NOW));
}

#[test]
fn a_password_change_needs_a_live_token() {
    let (_dir, mut db, mut vault) = with_record();
    let phone = vault.log_in(&mut db, PHONE, PASSWORD);
    let new = vault.record(NEW_PASSWORD);
    let before = stored_record(&db);
    let access = hash(&phone.access_token);
    for (sent, now) in [(&access, NOW + 900), (&hash("unknown"), NOW)] {
        let change = db.change_password(sent, &new, now);
        assert_eq!(change, Ok(PasswordChange::InvalidToken));
    }
    assert_eq!(stored_record(&db), before);
    let change = db.change_password(&access, &new, NOW + 899);
    assert_eq!(change, Ok(PasswordChange::Stored));
}

#[test]
fn a_token_without_a_record_is_damage_and_changes_nothing() {
    let (_dir, mut db) = new_database();
    let phone = tokens_without_login(&mut db, PHONE, NOW).unwrap();
    let before = content(&db.conn);
    let new = Vault::new().record(NEW_PASSWORD);
    let change = db.change_password(&hash(&phone.access_token), &new, NOW);
    assert_eq!(change, Err(Error::Damaged));
    assert_eq!(content(&db.conn), before);
}

#[test]
fn a_login_whose_record_or_device_is_gone_gives_no_tokens() {
    for sql in [
        "DELETE FROM credential",
        "DELETE FROM device_key",
        "UPDATE device_key SET account_uuid=x'05050505050505050505050505050505'",
    ] {
        let (_dir, mut db, mut vault) = with_record();
        let login = vault.logged_in(&db, PHONE, PASSWORD);
        db.conn.execute(sql, []).unwrap();
        assert!(db.login(login, NOW).unwrap().is_none(), "{sql}");
        assert_eq!(count(&db.conn, "access_token"), 0);
    }
}

// --- Devices ---

#[test]
fn a_device_that_exists_keeps_its_key_and_its_tokens() {
    let (_dir, mut db) = new_database();
    tokens_without_login(&mut db, PHONE, NOW).unwrap();
    let before = content(&db.conn);
    let other = DeviceKey {
        account: OTHER_ACCOUNT,
        pubkey: [9; 32],
    };
    assert_eq!(db.add_device(PHONE, &other), Err(Error::DeviceExists));
    assert_eq!(content(&db.conn), before);
    let found = db.find_device(PHONE).unwrap().unwrap();
    assert!(found.account == ACCOUNT && found.pubkey == KEY);
    assert!(db.find_device(DeviceId([9; 16])).unwrap().is_none());
}

#[test]
fn a_refresh_token_belongs_to_its_device() {
    let (_dir, mut db) = new_database();
    let first = tokens_without_login(&mut db, PHONE, NOW).unwrap();
    let sent = hash(&first.refresh_token);
    for device in [LAPTOP, STRANGER, DeviceId([9; 16])] {
        let answer = db.refresh(device, &sent, NOW).unwrap();
        assert_eq!(name(&answer), "unknown");
        assert_eq!(db.find_refresh(device, &sent, NOW), Ok(Judgment::Unknown));
    }
    assert_eq!(db.find_refresh(PHONE, &sent, NOW), Ok(Judgment::Live));

    // A *spent* one: from its own device a reuse, and from any other no reason to revoke that one.
    let second = pair(db.refresh(PHONE, &sent, NOW));
    assert_eq!(db.use_access(&hash(&second.access_token), NOW), Ok(Ok(())));
    let later = NOW + 121;
    assert_eq!(db.find_refresh(PHONE, &sent, later), Ok(Judgment::Reused));
    for device in [LAPTOP, STRANGER] {
        assert_eq!(db.find_refresh(device, &sent, later), Ok(Judgment::Unknown));
        let answer = db.refresh(device, &sent, later).unwrap();
        assert_eq!(name(&answer), "unknown");
    }
}

/// Codes 1, 2 and 3 of SCR-064, and the first use that `vault-core` must report.
#[test]
fn inv_4_a_late_copy_a_reuse_and_an_unknown_token_are_told_apart() {
    let (_dir, mut db) = new_database();
    let first = tokens_without_login(&mut db, PHONE, NOW).unwrap();
    let second = pair(db.refresh(PHONE, &hash(&first.refresh_token), NOW));
    let access = hash(&second.access_token);
    let first_use =
        |db: &AuthDb, token: &TokenHash| db.find_access(token, NOW).unwrap().unwrap().first_use;
    assert!(first_use(&db, &access));
    assert!(!first_use(&db, &hash(&first.access_token)));
    assert_eq!(db.use_access(&access, NOW), Ok(Ok(())));
    assert!(!first_use(&db, &access));

    let sent = hash(&first.refresh_token);
    for (now, expected, judgment) in [
        (NOW + 120, "late copy", Judgment::LateCopy),
        (NOW + 121, "reused", Judgment::Reused),
        (NOW + 30 * DAY, "unknown", Judgment::Unknown),
    ] {
        assert_eq!(db.find_refresh(PHONE, &sent, now), Ok(judgment));
        assert_eq!(name(&db.refresh(PHONE, &sent, now).unwrap()), expected);
    }
}

// --- Times ---

/// SCR-062, test 6b.
#[test]
fn a_spent_token_ends_with_the_earlier_of_the_two() {
    for (second_made, end) in [(NOW - 30, NOW - 30 + 30 * DAY), (NOW + 30, NOW + 30 * DAY)] {
        let (_dir, mut db) = new_database();
        let first = tokens_without_login(&mut db, PHONE, NOW).unwrap();
        let second = pair(db.refresh(PHONE, &hash(&first.refresh_token), second_made));
        let used = db.use_access(&hash(&second.access_token), second_made);
        assert_eq!(used, Ok(Ok(())));
        let sql = "SELECT spent, expires FROM refresh_token WHERE state='spent'";
        let row = db
            .conn
            .query_row(sql, [], |row| Ok((row.get(0)?, row.get(1)?)));
        assert_eq!(row, Ok((second_made.cast_signed(), end.cast_signed())));
    }
}

#[test]
fn a_time_that_does_not_fit_is_an_error_and_changes_nothing() {
    let (dir, mut db, mut vault) = with_record();
    let first = vault.log_in(&mut db, PHONE, PASSWORD);
    let (access, refresh) = (hash(&first.access_token), hash(&first.refresh_token));
    let record = vault.record(NEW_PASSWORD);
    let before = content(&db.conn);
    for now in [TOO_LATE, u64::MAX] {
        assert_eq!(db.find_access(&access, now).err(), Some(Error::Time));
        assert_eq!(
            db.find_access(&hash("unknown"), now).err(),
            Some(Error::Time)
        );
        assert_eq!(db.find_refresh(PHONE, &refresh, now), Err(Error::Time));
        assert_eq!(db.refresh(PHONE, &refresh, now).err(), Some(Error::Time));
        assert_eq!(db.use_access(&access, now), Err(Error::Time));
        assert_eq!(db.log_out(&access, now), Err(Error::Time));
        assert_eq!(db.change_password(&access, &record, now), Err(Error::Time));
        assert_eq!(db.forget_expired(now), Err(Error::Time));
        let login = vault.logged_in(&db, PHONE, PASSWORD);
        assert_eq!(db.login(login, now).err(), Some(Error::Time));
        assert_eq!(
            AuthDb::open(&dir.file(), RULES, now).err(),
            Some(Error::Time)
        );
        let new = Dir::new();
        assert_eq!(AuthDb::create(&new.file(), now), Err(Error::Time));
        assert!(!new.file().exists());
    }
    // The time fits, and the end of a token does not.
    let last = TOO_LATE - 30 * DAY;
    let login = vault.logged_in(&db, PHONE, PASSWORD);
    assert_eq!(db.login(login, last).err(), Some(Error::Time));
    assert_eq!(content(&db.conn), before);
    let login = vault.logged_in(&db, PHONE, PASSWORD);
    let (made, _) = db.login(login, last - 1).unwrap().unwrap();
    let before = content(&db.conn);
    let answer = db.refresh(PHONE, &hash(&made.refresh_token), last);
    assert_eq!(answer.err(), Some(Error::Time));
    assert_eq!(content(&db.conn), before);
}

// --- The clean-up ---

/// How many refresh and access tokens a device has in the file.
fn rows(db: &AuthDb, device: DeviceId) -> (i64, i64) {
    let sql = "SELECT (SELECT count(*) FROM refresh_token WHERE device_id=?1), \
               (SELECT count(*) FROM access_token WHERE device_id=?1)";
    db.conn
        .query_row(sql, [device.0], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
}

/// Each device: a *spent*, a *replaced* and a *newest* token with their access tokens.
fn three_generations(db: &mut AuthDb) -> [Pair; 3] {
    [PHONE, LAPTOP, STRANGER].map(|device| {
        let first = tokens_without_login(db, device, NOW).unwrap();
        let second = pair(db.refresh(device, &hash(&first.refresh_token), NOW));
        // A day later, so it outlives the others.
        pair(db.refresh(device, &hash(&second.refresh_token), NOW + DAY))
    })
}

#[test]
fn an_event_deletes_the_expired_rows_of_its_own_device_only() {
    let (_dir, mut db) = new_database();
    let [phone, ..] = three_generations(&mut db);
    // The access tokens of the first day went with the refresh of the second.
    let all = [PHONE, LAPTOP, STRANGER];
    assert_eq!(all.map(|device| rows(&db, device)), [(3, 1); 3]);
    // A refresh, a refusal, and a use of a token that is still there.
    let later = NOW + 30 * DAY;
    let next = pair(db.refresh(PHONE, &hash(&phone.refresh_token), later));
    assert_eq!(rows(&db, PHONE), (2, 1));
    assert_eq!(
        [LAPTOP, STRANGER].map(|device| rows(&db, device)),
        [(3, 1); 2]
    );
    let unknown = db.refresh(LAPTOP, &hash("unknown"), later).unwrap();
    assert_eq!(name(&unknown), "unknown");
    assert_eq!(rows(&db, LAPTOP), (1, 0));
    assert_eq!(db.use_access(&hash(&next.access_token), later), Ok(Ok(())));
    assert_eq!(rows(&db, STRANGER), (3, 1));
}

#[test]
fn a_password_change_cleans_its_device_too() {
    let (_dir, mut db, vault) = with_record();
    let first = tokens_without_login(&mut db, PHONE, NOW).unwrap();
    pair(db.refresh(PHONE, &hash(&first.refresh_token), NOW));
    let ends = "UPDATE refresh_token SET expires=?1 WHERE state='replaced'";
    db.conn.execute(ends, [NOW.cast_signed()]).unwrap();
    let new = vault.record(NEW_PASSWORD);
    let change = db.change_password(&hash(&first.access_token), &new, NOW);
    assert_eq!(change, Ok(PasswordChange::Stored));
    assert_eq!(rows(&db, PHONE), (1, 2));
}

/// This database does not know which device is revoked, so the call has no exception for one.
#[test]
fn the_call_at_the_start_deletes_what_has_expired_of_every_device() {
    let (_dir, mut db) = new_database();
    three_generations(&mut db);
    let all = [PHONE, LAPTOP, STRANGER];
    db.forget_expired(NOW + DAY + 899).unwrap();
    assert_eq!(all.map(|device| rows(&db, device)), [(3, 1); 3]);
    db.forget_expired(NOW + DAY + 900).unwrap();
    assert_eq!(all.map(|device| rows(&db, device)), [(3, 0); 3]);
    db.forget_expired(NOW + 30 * DAY - 1).unwrap();
    assert_eq!(all.map(|device| rows(&db, device)), [(3, 0); 3]);
    db.forget_expired(NOW + 30 * DAY).unwrap();
    assert_eq!(all.map(|device| rows(&db, device)), [(1, 0); 3]);
    // Again: nothing more.
    let before = content(&db.conn);
    db.forget_expired(NOW + 30 * DAY).unwrap();
    assert_eq!(content(&db.conn), before);
}

// --- Secrets ---

/// Picks `true` for a type with `Debug`, and falls back to the trait's `false` for one without.
struct Probe<T>(PhantomData<T>);

impl<T: Debug> Probe<T> {
    const HAS_DEBUG: bool = true;
}

trait WithoutDebug {
    const HAS_DEBUG: bool = false;
}

impl<T> WithoutDebug for Probe<T> {}

/// Checked by the compiler.
#[test]
fn inv_7_nothing_that_comes_from_a_row_can_be_printed() {
    const {
        assert!(Probe::<Error>::HAS_DEBUG);
        assert!(!Probe::<Access>::HAS_DEBUG);
        assert!(!Probe::<DeviceKey>::HAS_DEBUG);
        assert!(!Probe::<Recovery>::HAS_DEBUG);
        assert!(!Probe::<LatestRecovery>::HAS_DEBUG);
        assert!(!Probe::<RefreshAnswer>::HAS_DEBUG);
        assert!(!Probe::<AuthDb>::HAS_DEBUG);
    }
}
