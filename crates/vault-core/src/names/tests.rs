//! On a real `system.db`.

use std::fs;

use inkfold_tenancy::open_database;

use super::*;

#[test]
fn a_login_is_read_and_everything_else_is_no_login() {
    let name = format!("inkfold-names-{}", std::process::id());
    let directory = std::env::temp_dir().join(name);
    fs::remove_dir_all(&directory).ok();
    fs::create_dir(&directory).unwrap();
    let file = directory.join("system.db");
    let db = Arc::new(SystemDb::create(&file, 1_800_000_000).unwrap());
    open_database(&file)
        .unwrap()
        .execute_batch(
            "PRAGMA ignore_check_constraints=ON; \
             INSERT INTO account VALUES(x'01010101010101010101010101010101', 'anna', 'member', 'active', 1, 1, NULL, 1); \
             INSERT INTO account VALUES(x'02020202020202020202020202020202', x'00', 'member', 'active', 1, 1, NULL, 1);",
        )
        .unwrap();
    assert_eq!(
        Logins::login(&db, AccountId([1; 16])).ok().as_deref(),
        Some("anna")
    );
    // A damaged login, and no such account.
    for number in [2, 3] {
        assert!(
            Logins::login(&db, AccountId([number; 16])).is_err(),
            "{number}"
        );
    }
    fs::remove_dir_all(&directory).ok();
}
