//! Card T32e: the ids of all accounts, and one login.

use std::fmt::{Debug, Display};
use std::sync::mpsc;

use super::*;

/// An account beside those of [`Dir::with_devices`], in any state.
fn add(db: &SystemDb, id: [u8; 16], login: &str, state: &str) {
    lock(&db.writer)
        .execute(
            "INSERT INTO account VALUES(?1, ?2, 'member', ?3, 1, 1, NULL, 1)",
            (id, login, state),
        )
        .unwrap();
}

fn ids(db: &SystemDb) -> Vec<[u8; 16]> {
    db.account_ids()
        .unwrap()
        .into_iter()
        .map(|id| id.0)
        .collect()
}

fn login(db: &SystemDb, id: AccountId) -> Result<Option<String>, SystemError> {
    Ok(db.login(id)?.map(Login::into_text))
}

#[test]
fn the_ids_of_accounts_in_every_state_come_out_ascending() {
    let dir = Dir::new();
    let db = SystemDb::create(&dir.file(), 5).unwrap();
    assert_eq!(ids(&db), Vec::<[u8; 16]>::new());
    for (n, state) in [
        (5, "invited"),
        (3, "active"),
        (4, "suspended"),
        (1, "offboarding"),
        (2, "deleted"),
    ] {
        add(&db, [n; 16], state, state);
    }
    assert_eq!(ids(&db), [1, 2, 3, 4, 5].map(|n| [n; 16]));
}

#[test]
fn the_ids_are_ordered_by_the_query_and_not_by_the_storage() {
    let dir = Dir::new();
    let db = dir.with_devices();
    // The real table has an index on `uuid` that sorts even without an `ORDER BY`. This one has none, so without
    // the clause the rows come out as they went in.
    damage(
        &db,
        "DROP TABLE account; CREATE TABLE account(uuid, login); \
         INSERT INTO account VALUES(x'03030303030303030303030303030303', 'c'); \
         INSERT INTO account VALUES(x'02020202020202020202020202020202', 'b'); \
         INSERT INTO account VALUES(x'01010101010101010101010101010101', 'a');",
    );
    assert_eq!(ids(&db), [1, 2, 3].map(|n| [n; 16]));
}

#[test]
fn the_ids_are_read_while_the_writer_is_taken() {
    let dir = Dir::new();
    let db = dir.with_devices();
    let writer = lock(&db.writer);
    let (send, receive) = mpsc::channel();
    let found = std::thread::scope(|scope| {
        scope.spawn(|| send.send(ids(&db)));
        let found = receive.recv_timeout(Duration::from_secs(10));
        // Before the scope ends, so that a call that waits for the writer fails the test and does not hang it.
        drop(writer);
        found
    });
    assert_eq!(found, Ok(vec![ANNA.0, BEN.0]));
}

#[test]
fn a_login_is_read_while_the_writer_is_taken() {
    let dir = Dir::new();
    let db = dir.with_devices();
    let writer = lock(&db.writer);
    let (send, receive) = mpsc::channel();
    let found = std::thread::scope(|scope| {
        scope.spawn(|| send.send(login(&db, ANNA)));
        let found = receive.recv_timeout(Duration::from_secs(10));
        // Before the scope ends, so that a call that waits for the writer fails the test and does not hang it.
        drop(writer);
        found
    });
    assert_eq!(found, Ok(Ok(Some("anna".into()))));
}

#[test]
fn a_damaged_id_is_left_out_and_counted() {
    let dir = Dir::new();
    let db = dir.with_devices();
    // 15 bytes sorts before Anna's id and the text before every blob, so neither can end the list unnoticed.
    damage(
        &db,
        "INSERT INTO account VALUES(zeroblob(15), 'short', 'member', 'active', 1, 1, NULL, 1); \
         INSERT INTO account VALUES('sixteen-letters!', 'text', 'member', 'active', 1, 1, NULL, 1);",
    );
    assert_eq!(ids(&db), [ANNA.0, BEN.0]);
    assert_eq!(db.damaged().unwrap().ids, 2);
}

#[test]
fn each_account_has_its_own_login_and_an_unknown_id_has_none() {
    let dir = Dir::new();
    let db = dir.with_devices();
    assert_eq!(login(&db, ANNA), Ok(Some("anna".into())));
    assert_eq!(login(&db, BEN), Ok(Some("ben".into())));
    assert_eq!(login(&db, AccountId([9; 16])), Ok(None));
}

#[test]
fn a_login_that_is_no_text_of_1_to_299_bytes_is_a_damaged_row() {
    let dir = Dir::new();
    let db = dir.with_devices();
    let longest = "a".repeat(299);
    add(&db, [3; 16], &longest, "active");
    add(&db, [4; 16], &"b".repeat(300), "active");
    add(&db, [5; 16], "", "active");
    add(&db, [6; 16], "six", "active");
    add(&db, [7; 16], "seven", "active");
    damage(
        &db,
        "UPDATE account SET login=x'616e6e61' WHERE uuid=x'06060606060606060606060606060606'; \
         UPDATE account SET login=CAST(x'ff' AS TEXT) WHERE uuid=x'07070707070707070707070707070707';",
    );
    assert_eq!(login(&db, AccountId([3; 16])), Ok(Some(longest)));
    for n in 4..=7 {
        assert_eq!(
            login(&db, AccountId([n; 16])),
            Err(SystemError::DamagedRow),
            "{n}"
        );
    }
    // The column turns a number into text, so only a table of another shape can hold one.
    damage(
        &db,
        "DROP TABLE account; CREATE TABLE account(uuid, login); INSERT INTO account VALUES(x'a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1', 5);",
    );
    assert_eq!(login(&db, ANNA), Err(SystemError::DamagedRow));
}

#[test]
fn a_login_changed_by_another_connection_is_seen_by_the_next_call() {
    let dir = Dir::new();
    let db = dir.with_devices();
    assert_eq!(login(&db, ANNA), Ok(Some("anna".into())));
    crate::open_database(&dir.file())
        .unwrap()
        .execute("UPDATE account SET login='anne' WHERE uuid=?1", [ANNA.0])
        .unwrap();
    assert_eq!(login(&db, ANNA), Ok(Some("anne".into())));
}

#[test]
fn after_an_error_no_login_from_before_is_given() {
    let dir = Dir::new();
    let db = dir.with_devices();
    assert_eq!(login(&db, ANNA), Ok(Some("anna".into())));
    damage(&db, "UPDATE account SET login='' WHERE login='anna'");
    assert_eq!(login(&db, ANNA), Err(SystemError::DamagedRow));
    damage(&db, "UPDATE account SET login='anne' WHERE login=''");
    assert_eq!(login(&db, ANNA), Ok(Some("anne".into())));
}

/// The doctests of [`Login`] say the same, but CI runs none of this crate.
#[test]
fn inv_7_a_login_has_no_debug_and_no_display() {
    /// Has `has_none` for a type without `Debug` only: with it, two impls fit and this does not compile.
    trait NoDebug<A> {
        fn has_none() {}
    }
    impl<T> NoDebug<()> for T {}
    impl<T: Debug> NoDebug<u8> for T {}
    /// The same for `Display`.
    trait NoDisplay<A> {
        fn has_none() {}
    }
    impl<T> NoDisplay<()> for T {}
    impl<T: Display> NoDisplay<u8> for T {}
    <Login as NoDebug<_>>::has_none();
    <Login as NoDisplay<_>>::has_none();
}

#[test]
fn inv_7_an_error_of_a_login_does_not_show_it() {
    let dir = Dir::new();
    let db = dir.with_devices();
    damage(
        &db,
        "UPDATE account SET login=printf('canary-4711%.*c', 300, 'x') WHERE login='anna'",
    );
    let error = login(&db, ANNA).unwrap_err();
    let shown = format!("{error} {error:?}");
    assert!(!shown.contains("canary"), "{shown}");
    assert!(std::error::Error::source(&error).is_none());
}

/// Not a check: prints what the call costs with 250 accounts.
/// `cargo test -p inkfold-tenancy --release -- --ignored --nocapture the_cost_of_account_ids`
#[test]
#[ignore = "a measurement"]
fn the_cost_of_account_ids() {
    let dir = Dir::new();
    let db = SystemDb::create(&dir.file(), 5).unwrap();
    for n in 1..=250_u128 {
        add(&db, n.to_be_bytes(), &n.to_string(), "active");
    }
    let start = std::time::Instant::now();
    assert_eq!(ids(&db).len(), 250);
    println!("account_ids of 250: {:?}", start.elapsed());
}

#[test]
fn each_of_the_five_states_is_read() {
    let dir = Dir::new();
    let db = SystemDb::create(&dir.file(), 5).unwrap();
    for (n, text, state) in [
        (1, "invited", AccountState::Invited),
        (2, "active", AccountState::Active),
        (3, "suspended", AccountState::Suspended),
        (4, "offboarding", AccountState::Offboarding),
        (5, "deleted", AccountState::Deleted),
    ] {
        add(&db, [n; 16], text, text);
        assert_eq!(db.account_state(AccountId([n; 16])), Ok(Some(state)));
    }
}

#[test]
fn an_unknown_account_has_no_state() {
    let dir = Dir::new();
    let db = dir.with_devices();
    assert_eq!(db.account_state(AccountId([9; 16])), Ok(None));
}

#[test]
fn a_damaged_state_is_a_damaged_row() {
    let dir = Dir::new();
    let db = dir.with_devices();
    for state in ["'gone'", "'Active'", "''", "x'616374697665'"] {
        damage(
            &db,
            &format!("UPDATE account SET state={state} WHERE login='anna'"),
        );
        assert_eq!(
            db.account_state(ANNA),
            Err(SystemError::DamagedRow),
            "{state}"
        );
    }
}

#[test]
fn only_the_state_of_the_account_asked_for_is_read() {
    let dir = Dir::new();
    let db = dir.with_devices();
    damage(
        &db,
        "UPDATE account SET state='suspended' WHERE login='ben'",
    );
    assert_eq!(db.account_state(ANNA), Ok(Some(AccountState::Active)));
    assert_eq!(db.account_state(BEN), Ok(Some(AccountState::Suspended)));
    damage(&db, "UPDATE account SET state='gone' WHERE login='anna'");
    assert_eq!(db.account_state(BEN), Ok(Some(AccountState::Suspended)));
}

#[test]
fn a_null_state_and_a_failure_of_sqlite_are_errors() {
    let dir = Dir::new();
    let db = dir.with_devices();
    damage(
        &db,
        "DROP TABLE account; CREATE TABLE account(uuid, login, state); \
         INSERT INTO account VALUES(x'a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1', 'anna', NULL);",
    );
    assert_eq!(db.account_state(ANNA), Err(SystemError::DamagedRow));
    damage(&db, "DROP TABLE account; CREATE TABLE account(uuid, login)");
    assert!(matches!(
        db.account_state(ANNA),
        Err(SystemError::Database(_))
    ));
}

#[test]
fn a_state_is_read_while_the_writer_is_taken() {
    let dir = Dir::new();
    let db = dir.with_devices();
    let writer = lock(&db.writer);
    let (send, receive) = mpsc::channel();
    let found = std::thread::scope(|scope| {
        scope.spawn(|| send.send(db.account_state(ANNA)));
        let found = receive.recv_timeout(Duration::from_secs(10));
        // Before the scope ends, so that a call that waits for the writer fails the test and does not hang it.
        drop(writer);
        found
    });
    assert_eq!(found, Ok(Ok(Some(AccountState::Active))));
}
