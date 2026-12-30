//! Card T32e: the ids of all accounts, and one login.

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
