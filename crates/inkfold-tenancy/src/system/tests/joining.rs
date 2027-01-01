//! The install, invites and new devices (SCR-070, decisions 4, 7, 9 and 10; SCR-071, decisions 5 and 6).

use inkfold_signed::directory::row_key;

use super::*;

const CARA: AccountId = AccountId([0xc3; 16]);
const CARAS: DeviceId = DeviceId([4; 16]);
const NEW: DeviceId = DeviceId([7; 16]);
const NOW: i64 = 1_000;
/// Every invite here holds 100 seconds.
const OVER: i64 = 1_100;
const AIK: [u8; 32] = [0xaa; 32];
const BODY: [u8; 32] = [0xbb; 32];

/// Anna, an owner with two devices; Cara, an administrator; and Ben, a member. All are active.
fn people(dir: &Dir) -> SystemDb {
    drop(emptied(dir));
    let db = SystemDb::open(&dir.file()).unwrap();
    add_people(&db);
    run(
        &db,
        "INSERT INTO account VALUES(unhex(replace(hex(zeroblob(16)),'00','c3')),'cara','admin','active',1,1,NULL,1); \
         INSERT INTO device_index(device_id, account_uuid) \
         VALUES(unhex(replace(hex(zeroblob(16)),'00','04')), unhex(replace(hex(zeroblob(16)),'00','c3')))",
    );
    db
}

fn run(db: &SystemDb, sql: &str) {
    lock(&db.writer).execute_batch(sql).unwrap();
}

fn id(n: u8) -> AccountId {
    AccountId([n; 16])
}

fn invite(n: u8, role: Role) -> NewInvite {
    NewInvite {
        account: id(n),
        has_folder: false,
        key: [n; 32],
        login: login(n),
        role,
        quota: QuotaLimit::new(5).unwrap(),
        outbound_per_day: QuotaLimit::new(6).unwrap(),
        lifetime: Lifetime::new(100).unwrap(),
    }
}

fn login(n: u8) -> String {
    format!("login-{n}@example.org")
}

/// Every row of every table that a call of this card may write.
fn all(db: &SystemDb) -> Vec<(&'static str, Vec<Value>)> {
    let conn = lock(&db.writer);
    let mut found = Vec::new();
    for table in [
        "account",
        "address",
        "device_index",
        "directory",
        "domain",
        "install",
        "invite",
        "audit",
    ] {
        let mut statement = conn
            .prepare(&format!("SELECT * FROM {table} ORDER BY 1"))
            .unwrap();
        let columns = statement.column_count();
        let read = statement
            .query_map([], |row| (0..columns).map(|i| row.get(i)).collect())
            .unwrap();
        found.extend(read.map(|row| (table, row.unwrap())));
    }
    found
}

fn count(db: &SystemDb, what: &str) -> i64 {
    lock(&db.writer)
        .query_row(&format!("SELECT count(*) FROM {what}"), [], |row| {
            row.get(0)
        })
        .unwrap()
}

/// Role, state, key and time of the last change.
fn stored(
    db: &SystemDb,
    AccountId(id): AccountId,
) -> Option<(String, String, Option<Vec<u8>>, i64)> {
    lock(&db.writer)
        .query_row(
            "SELECT role, state, aik_pub, updated FROM account WHERE uuid=?1",
            [id],
            |row| row.try_into(),
        )
        .optional()
        .unwrap()
}

/// Actor, action, target and detail of an entry.
type Told = (Option<Vec<u8>>, String, Vec<u8>, Vec<u8>);

/// Without the three entries of [`emptied`], which every log here begins with.
fn log(db: &SystemDb) -> Vec<Told> {
    let mut found = whole_log(db);
    let founding = [
        told(None, "domainAdded", id(0), &1_i64.to_be_bytes()),
        told(None, "inviteMade", id(0x01), &[3]),
        told(None, "inviteWithdrawn", id(0x01), &[]),
    ];
    assert_eq!(found[..3], founding);
    found.split_off(3)
}

fn whole_log(db: &SystemDb) -> Vec<Told> {
    assert!(matches!(db.check_chain(), Ok(Chain::Whole(_))));
    lock(&db.writer)
        .prepare("SELECT actor, action, target, substr(entry,45) FROM audit ORDER BY seq")
        .unwrap()
        .query_map([], |row| row.try_into())
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn told(by: Option<AccountId>, action: &str, AccountId(target): AccountId, detail: &[u8]) -> Told {
    let by = by.map(|AccountId(id)| id.into());
    (by, action.into(), target.into(), detail.into())
}

fn anna(db: &SystemDb) -> InviteScope<'_> {
    InviteScope::new(db, ANNA, ANNAS)
}

fn make(
    scope: &InviteScope<'_>,
    new: &NewInvite,
    now: i64,
) -> Result<Result<i64, InviteRefusal>, AdminError> {
    let mut found = None;
    scope.set_invites(std::slice::from_ref(new), &[], now, |created, removed| {
        assert_eq!((created.len(), removed.len()), (1, 0));
        found = Some(created[0]);
        true
    })?;
    Ok(found.unwrap())
}

fn withdraw(scope: &InviteScope<'_>, target: AccountId, now: i64) -> Result<(), InviteRefusal> {
    let mut found = None;
    scope
        .set_invites(&[], &[target], now, |created, removed| {
            assert_eq!((created.len(), removed.len()), (0, 1));
            found = Some(removed[0]);
            true
        })
        .unwrap();
    found.unwrap()
}

/// Anna invites account `n`.
fn invited(db: &SystemDb, n: u8, role: Role) {
    assert_eq!(make(&anna(db), &invite(n, role), NOW), Ok(Ok(OVER)));
}

/// Checks what comes of a call, and that it changed no row.
fn refused<T: PartialEq + std::fmt::Debug>(db: &SystemDb, expected: &T, call: impl FnOnce() -> T) {
    let before = all(db);
    assert_eq!(call(), *expected);
    assert!(all(db) == before, "a row changed: {expected:?}");
}

#[test]
fn a_version_2_file_with_rows_migrates_and_keeps_them() {
    let dir = Dir::new();
    let db = dir.with_devices_in(&MIGRATIONS[..2]);
    assert_eq!(revoke(&db, BENS), Revoked::Now);
    run(
        &db,
        "INSERT INTO domain VALUES(1,'example.org','active',''); \
         INSERT INTO intent VALUES(1,'aliasKill',zeroblob(16),zeroblob(32),'pending'); \
         INSERT INTO submission_key VALUES(1,x'01')",
    );
    let tables = [
        "account",
        "device_index",
        "domain",
        "address",
        "intent",
        "audit",
        "submission_key",
    ];
    let dump = |conn: &Connection, legacy: bool| -> Vec<Vec<Value>> {
        let mut found = Vec::new();
        for table in tables {
            let mut statement = conn
                .prepare(&format!("SELECT * FROM {table} ORDER BY 1"))
                .unwrap();
            let columns = statement.column_count();
            let rows = statement
                .query_map([], |row| (0..columns).map(|i| row.get(i)).collect())
                .unwrap();
            for row in rows {
                let mut row: Vec<Value> = row.unwrap();
                if legacy && table == "device_index" {
                    row.push(Value::Integer(0));
                }
                found.push(row);
            }
        }
        found
    };
    let before = dump(&lock(&db.writer), true);
    assert_eq!(before.len(), 9);
    drop(db);
    assert_eq!(
        SystemDb::open(&dir.file()).err(),
        Some(SystemError::NotMigrated)
    );

    let conn = crate::open_database(&dir.file()).unwrap();
    for _ in 0..2 {
        migrate_system(&conn, 6).unwrap();
        assert_eq!(dump(&conn, false), before);
    }
    drop(conn);
    let db = SystemDb::open(&dir.file()).unwrap();
    assert_eq!((count(&db, "install"), count(&db, "invite")), (0, 0));
    // A file with accounts gets its key from no call: here it is put in by hand.
    run(
        &db,
        "INSERT INTO directory(id, dir_key) VALUES(1,zeroblob(32))",
    );
    invited(&db, 0x10, Role::Member);
}

#[test]
fn a_lifetime_is_a_second_to_a_day() {
    for (seconds, good) in [
        (0, false),
        (1, true),
        (86_400, true),
        (86_401, false),
        (u32::MAX, false),
    ] {
        assert_eq!(Lifetime::new(seconds).is_some(), good, "{seconds}");
    }
}

/// SCR-070, decision 10. Each case: the caller, the role of the invited account, and whether both calls are allowed.
#[test]
fn inv_11_who_may_invite_whom_and_withdraw_whose_invite() {
    for (actor, device, role, byte, allowed) in [
        (ANNA, ANNAS, Role::Owner, 3, true),
        (ANNA, ANNAS, Role::Admin, 2, true),
        (ANNA, ANNAS, Role::Member, 1, true),
        (CARA, CARAS, Role::Owner, 3, false),
        (CARA, CARAS, Role::Admin, 2, false),
        (CARA, CARAS, Role::Member, 1, true),
    ] {
        let dir = Dir::new();
        let db = people(&dir);
        let scope = InviteScope::new(&db, actor, device);
        if allowed {
            assert_eq!(make(&scope, &invite(0x10, role), NOW), Ok(Ok(OVER)));
            assert_eq!(
                log(&db),
                [told(Some(actor), "inviteMade", id(0x10), &[byte])]
            );
            assert_eq!(withdraw(&scope, id(0x10), NOW), Ok(()));
            assert_eq!(log(&db).len(), 2);
            assert_eq!(
                log(&db)[1],
                told(Some(actor), "inviteWithdrawn", id(0x10), &[])
            );
            assert_eq!((stored(&db, id(0x10)), count(&db, "invite")), (None, 0));
        } else {
            let no = InviteRefusal::Forbidden;
            refused(&db, &Ok(Err(no)), || make(&scope, &invite(0x10, role), NOW));
            invited(&db, 0x10, role);
            refused(&db, &Err(no), || withdraw(&scope, id(0x10), NOW));
        }
    }
}

/// A member; a suspended owner; nobody; an owner with an unknown device, with another's, and with a revoked one.
#[test]
fn inv_4_who_may_not_administer_makes_and_withdraws_nothing() {
    let dir = Dir::new();
    let db = people(&dir);
    revoke(&db, ANNAS_OTHER);
    invited(&db, 0x10, Role::Member);
    let check = |actor, device| {
        let scope = InviteScope::new(&db, actor, device);
        // Late enough that the invite would be removed.
        refused(&db, &Err(AdminError::Forbidden), || {
            make(&scope, &invite(0x11, Role::Member), OVER)
        });
        refused(&db, &Err(AdminError::Forbidden), || {
            scope.set_invites(&[], &[id(0x10)], NOW, |_, _| true)
        });
    };
    for (actor, device) in [
        (BEN, BENS),
        (id(0x99), UNKNOWN),
        (ANNA, UNKNOWN),
        (ANNA, CARAS),
        (ANNA, ANNAS_OTHER),
    ] {
        check(actor, device);
    }
    run(
        &db,
        "UPDATE account SET state='suspended' WHERE login='anna'",
    );
    check(ANNA, ANNAS);
}

#[test]
fn an_invite_is_made_with_its_account() {
    let dir = Dir::new();
    let db = people(&dir);
    invited(&db, 0x10, Role::Admin);
    let rows = all(&db);
    let ids = Value::Blob(vec![0x10; 16]);
    let row = |table| rows.iter().find(|row| row.0 == table && row.1[0] == ids);
    let text = |text: &str| Value::Text(text.into());
    let account = [
        ids.clone(),
        text("login-16@example.org"),
        text("admin"),
        text("invited"),
        Value::Integer(5),
        Value::Integer(6),
        Value::Null,
        Value::Integer(NOW),
    ];
    assert_eq!(row("account").unwrap().1, account);
    let invite = [
        ids.clone(),
        Value::Blob(vec![0x10; 32]),
        Value::Blob(ANNA.0.into()),
        Value::Integer(OVER),
        Value::Null,
        Value::Null,
    ];
    assert_eq!(row("invite").unwrap().1, invite);
    // The door knows it at once, and no device is known.
    let page = AdminScope::new(&db, ANNA, ANNAS)
        .log(None, 9, None)
        .unwrap();
    assert_eq!(page.list[0].action, "inviteMade");
    assert_eq!(count(&db, "device_index"), 4);
}

/// SCR-101, point 6: each invite here breaks every rule from its own on, and the first is told.
#[test]
fn the_first_refusal_in_the_order_of_the_request_is_given() {
    let dir = Dir::new();
    let db = people(&dir);
    for n in 0x10..0x10 + 64 {
        invited(&db, n, Role::Member);
    }
    let cara = InviteScope::new(&db, CARA, CARAS);
    let mut new = invite(0x10, Role::Admin);
    let mut check = |expected, change: &dyn Fn(&mut NewInvite)| {
        change(&mut new);
        refused(&db, &Ok(Err(expected)), || make(&cara, &new, NOW));
    };
    check(InviteRefusal::Forbidden, &|_| {});
    // The 65th.
    check(InviteRefusal::TooMany, &|new| new.role = Role::Member);
    run(&db, "UPDATE invite SET used_at=1, used_sha256=zeroblob(32)");
    check(InviteRefusal::Account, &|_| {});
    check(InviteRefusal::Account, &|new| {
        new.account = id(0x99);
        new.has_folder = true;
    });
    check(InviteRefusal::Login, &|new| new.has_folder = false);
    check(InviteRefusal::Key, &|new| {
        new.login = "free@example.org".into();
    });
    new.key = [0x99; 32];
    assert_eq!(make(&cara, &new, NOW), Ok(Ok(OVER)));
}

/// SCR-101, point 8.
#[test]
fn the_log_shows_the_role_of_an_invite() {
    let dir = Dir::new();
    let db = people(&dir);
    let roles = [Role::Member, Role::Admin, Role::Owner];
    for (n, role) in (0x10..).zip(roles) {
        invited(&db, n, role);
    }
    assert_eq!(withdraw(&anna(&db), id(0x10), NOW), Ok(()));
    let log = AdminScope::new(&db, ANNA, ANNAS).log(None, 9, None);
    let shown: Vec<_> = log
        .unwrap()
        .list
        .iter()
        .map(|entry| (entry.action, entry.role, entry.quota))
        .collect();
    let expected = [
        ("inviteWithdrawn", None, None),
        ("inviteMade", Some(Role::Owner), None),
        ("inviteMade", Some(Role::Admin), None),
        ("inviteMade", Some(Role::Member), None),
        // Those of [`emptied`].
        ("inviteWithdrawn", None, None),
        ("inviteMade", Some(Role::Owner), None),
        ("domainAdded", None, None),
    ];
    assert_eq!(shown, expected);
}

/// The CTO's ruling on the review: the fifth and last check, after the login.
#[test]
fn a_taken_key_is_told_after_a_taken_login() {
    let dir = Dir::new();
    let db = people(&dir);
    invited(&db, 0x10, Role::Member);
    let joined = Joining::new(&db, id(0x10)).first_device(NEW, &AIK, &BODY, NOW);
    assert_eq!(joined, Ok(Ok(())));
    let mut new = NewInvite {
        key: [0x10; 32],
        login: login(0x10),
        ..invite(0x11, Role::Member)
    };
    // The key of a used invite stays taken, also when that is over.
    for now in [NOW, OVER] {
        new.login = login(0x10);
        refused(&db, &Ok(Err(InviteRefusal::Login)), || {
            make(&anna(&db), &new, now)
        });
        new.login = "free@example.org".into();
        refused(&db, &Ok(Err(InviteRefusal::Key)), || {
            make(&anna(&db), &new, now)
        });
    }
}

/// SCR-070, decision 10: the detail of number 8 is a role, and number 9 has none.
#[test]
fn an_entry_of_an_invite_has_one_form() {
    use super::super::audit::name;
    for (number, detail, expected) in [
        (8, &[1][..], Some("inviteMade")),
        (8, &[3], Some("inviteMade")),
        (8, &[0], None),
        (8, &[4], None),
        (8, &[], None),
        (8, &[1, 1], None),
        (9, &[], Some("inviteWithdrawn")),
        (9, &[1], None),
        (5, &[], None),
        (7, &[], Some("offboardingStarted")),
        (7, &[1], None),
    ] {
        assert_eq!(name(number, detail), expected, "{number} {detail:?}");
    }
}

#[test]
fn the_same_invite_again_is_refused() {
    let dir = Dir::new();
    let db = people(&dir);
    invited(&db, 0x10, Role::Member);
    for now in [NOW, OVER] {
        // Also when it ran out: an account id is never used again (SCR-070, decision 4).
        refused(&db, &Ok(Err(InviteRefusal::Account)), || {
            make(&anna(&db), &invite(0x10, Role::Member), now)
        });
    }
}

/// The name is that of the first ends. Since SCR-003, decision 1, a login is an address: at most 254 bytes.
#[test]
fn a_login_is_1_to_299_bytes_and_free() {
    let dir = Dir::new();
    let db = people(&dir);
    run(&db, "UPDATE account SET state='deleted' WHERE login='ben'");
    run(
        &db,
        "UPDATE account SET login=login||'@example.org' WHERE login IN('anna','ben')",
    );
    let mut new = invite(0x10, Role::Member);
    for login in [
        String::new(),
        "a".repeat(300),
        "\u{e9}".repeat(150),
        "anna".into(),
        "ben".into(),
        "anna@example.org".into(),
        "ben@example.org".into(),
    ] {
        new.login = login;
        refused(&db, &Ok(Err(InviteRefusal::Login)), || {
            make(&anna(&db), &new, NOW)
        });
    }
    let longest = format!("{}@example.org", "a".repeat(254 - 12));
    for (n, login) in [(0x10, "a@example.org".into()), (0x11, longest)] {
        let new = NewInvite {
            login,
            ..invite(n, Role::Member)
        };
        assert_eq!(make(&anna(&db), &new, NOW), Ok(Ok(OVER)));
        // What is stored can be read.
        let shown = AdminScope::new(&db, ANNA, ANNAS).accounts(&[new.account]);
        assert_eq!(shown.unwrap()[0].login, new.login);
    }
}

/// CTO's rulings 1 and 2 on this card. To the second: at the last one an invite holds, at `expires` it is over.
#[test]
fn an_invite_that_ran_out_makes_room_for_the_next() {
    let dir = Dir::new();
    let db = people(&dir);
    for n in 0x10..0x10 + 64 {
        invited(&db, n, if n == 0x10 { Role::Owner } else { Role::Member });
    }
    // One is used, and one has a device all the same: both stay.
    run(
        &db,
        "UPDATE invite SET used_at=1, used_sha256=zeroblob(32) WHERE hex(pubkey) LIKE '20%'; \
         INSERT INTO device_index(device_id, account_uuid, cert_serial, revoked) SELECT zeroblob(16), account_uuid, NULL, 0 FROM invite WHERE hex(pubkey) LIKE '21%'",
    );
    invited(&db, 0x90, Role::Member);
    let cara = InviteScope::new(&db, CARA, CARAS);
    let mut new = invite(0x91, Role::Member);
    new.login = login(0x10);
    refused(&db, &Ok(Err(InviteRefusal::TooMany)), || {
        make(&cara, &new, OVER - 1)
    });
    // One that is refused for itself removes nothing.
    let taken = NewInvite {
        login: login(0x20),
        ..new.clone()
    };
    refused(&db, &Ok(Err(InviteRefusal::Login)), || {
        make(&cara, &taken, OVER)
    });
    let entries = log(&db).len();
    assert_eq!(make(&cara, &new, OVER), Ok(Ok(OVER + 100)));
    assert_eq!(count(&db, "invite"), 3);
    assert_eq!(count(&db, "account WHERE state='invited'"), 3);
    for (n, stays) in [(0x10, false), (0x20, true), (0x21, true), (0x90, false)] {
        assert_eq!(stored(&db, id(n)).is_some(), stays, "{n}");
    }
    // Only the new one is told.
    assert_eq!(
        log(&db)[entries..],
        [told(Some(CARA), "inviteMade", id(0x91), &[1])]
    );
}

#[test]
fn only_an_unused_invite_is_withdrawn() {
    let dir = Dir::new();
    let db = people(&dir);
    for n in [0x10, 0x11, 0x12, 0x13] {
        invited(&db, n, Role::Member);
    }
    let joined = Joining::new(&db, id(0x10)).first_device(NEW, &AIK, &BODY, NOW);
    assert_eq!(joined, Ok(Ok(())));
    run(
        &db,
        "INSERT INTO device_index(device_id, account_uuid, cert_serial, revoked) SELECT zeroblob(16), account_uuid, NULL, 0 FROM invite WHERE hex(pubkey) LIKE '11%'; \
         UPDATE account SET state='active' WHERE login='login-18@example.org'",
    );
    for (target, why) in [
        (id(0x99), InviteRefusal::NotFound),
        (BEN, InviteRefusal::NotFound),
        (id(0x10), InviteRefusal::Forbidden),
        (id(0x11), InviteRefusal::Forbidden),
        (id(0x12), InviteRefusal::Forbidden),
    ] {
        refused(&db, &Err(why), || withdraw(&anna(&db), target, NOW));
    }
    // Also one that ran out; and a second time it is gone.
    assert_eq!(withdraw(&anna(&db), id(0x13), OVER), Ok(()));
    let again = Err(InviteRefusal::NotFound);
    refused(&db, &again, || withdraw(&anna(&db), id(0x13), OVER));
}

#[test]
fn a_call_does_each_in_order_and_one_refusal_holds_up_no_other() {
    let dir = Dir::new();
    let db = people(&dir);
    invited(&db, 0x10, Role::Member);
    let mut taken = invite(0x12, Role::Member);
    taken.login = login(0x11);
    let new = [
        invite(0x11, Role::Member),
        taken,
        invite(0x13, Role::Member),
    ];
    let gone = [id(0x10), id(0x99), id(0x13)];
    let set = |good| {
        anna(&db).set_invites(&new, &gone, NOW, |created, removed| {
            assert_eq!(created, [Ok(OVER), Err(InviteRefusal::Login), Ok(OVER)]);
            assert_eq!(removed, [Ok(()), Err(InviteRefusal::NotFound), Ok(())]);
            good
        })
    };
    refused(&db, &Err(AdminError::NoAnswer), || set(false));
    assert_eq!(set(true), Ok(()));
    assert_eq!(count(&db, "invite"), 1);
    assert!(stored(&db, id(0x11)).is_some());
    assert_eq!(log(&db).len(), 5);
}

#[test]
fn a_damaged_row_or_chain_changes_nothing() {
    let dir = Dir::new();
    let db = people(&dir);
    invited(&db, 0x10, Role::Member);
    let damaged = SystemError::DamagedRow;
    let twice = "INSERT INTO audit VALUES(9223372036854775807,x'',NULL,'x',NULL,x'',zeroblob(32))";
    damage(&db, twice);
    refused(&db, &Err(damaged.into()), || {
        make(&anna(&db), &invite(0x11, Role::Member), NOW)
    });
    refused(&db, &Err(damaged.into()), || {
        anna(&db).set_invites(&[], &[id(0x10)], NOW, |_, _| true)
    });
    damage(
        &db,
        "UPDATE account SET role='x' WHERE login='login-16@example.org'",
    );
    refused(&db, &Err(damaged.into()), || {
        anna(&db).set_invites(&[], &[id(0x10)], NOW, |_, _| true)
    });
    // An unused invite whose account has a key already.
    damage(
        &db,
        "UPDATE account SET aik_pub=x'01' WHERE login='login-16@example.org'",
    );
    let joining = Joining::new(&db, id(0x10));
    refused(&db, &Err(damaged), || {
        joining.first_device(NEW, &AIK, &BODY, NOW)
    });
    damage(
        &db,
        "UPDATE invite SET used_at=1, used_sha256=x'01'; UPDATE account SET state='x' WHERE login='login-16@example.org'",
    );
    refused(&db, &Err(damaged), || {
        joining.first_device(NEW, &AIK, &BODY, NOW)
    });
    refused(&db, &Err(damaged), || joining.activate(NOW));
    assert_eq!(db.invite(&[0x10; 32], NOW).err(), Some(damaged));
}

#[test]
fn an_invite_is_found_by_its_key_until_it_is_over() {
    let dir = Dir::new();
    let db = people(&dir);
    invited(&db, 0x10, Role::Member);
    invited(&db, 0x11, Role::Member);
    let found = |key: u8, now| db.invite(&[key; 32], now).unwrap();
    let mut expected = Invite {
        account: id(0x10),
        used_by: None,
    };
    assert!(found(0x10, OVER - 1) == Some(expected));
    let joined = Joining::new(&db, id(0x10)).first_device(NEW, &AIK, &BODY, NOW);
    assert_eq!(joined, Ok(Ok(())));
    expected.used_by = Some(BODY);
    assert!(found(0x10, OVER - 1) == Some(expected));
    assert!(found(0x10, OVER).is_none());
    assert!(found(0x12, NOW).is_none());
    // The row of a used one stays, whoever makes the next invite.
    assert_eq!(
        make(&anna(&db), &invite(0x13, Role::Member), OVER),
        Ok(Ok(OVER + 100))
    );
    assert!(found(0x10, NOW) == Some(expected));
    assert!(found(0x11, NOW).is_none());
}

#[test]
fn the_first_device_uses_the_invite_once() {
    let dir = Dir::new();
    let db = people(&dir);
    revoke(&db, BENS);
    invited(&db, 0x10, Role::Member);
    invited(&db, 0x11, Role::Member);
    let joining = Joining::new(&db, id(0x10));
    let join = |device, now| joining.first_device(device, &AIK, &BODY, now);
    let refuse = |why, device, now| refused(&db, &Ok(Err(why)), || join(device, now));
    refuse(JoinRefusal::NoInvite, NEW, OVER);
    refuse(JoinRefusal::DeviceExists, ANNAS, NOW);
    // Revoked.
    refuse(JoinRefusal::DeviceExists, BENS, NOW);
    refused(&db, &Ok(Err(JoinRefusal::NoInvite)), || {
        Joining::new(&db, BEN).first_device(NEW, &AIK, &BODY, NOW)
    });

    let other = stored(&db, id(0x11));
    assert_eq!(join(NEW, OVER - 1), Ok(Ok(())));
    let expected = (
        "member".into(),
        "invited".into(),
        Some(AIK.into()),
        OVER - 1,
    );
    assert_eq!(stored(&db, id(0x10)), Some(expected));
    assert_eq!(stored(&db, id(0x11)), other);
    let used = "invite WHERE used_at=1099 AND used_sha256=unhex(replace(hex(zeroblob(32)),'00','bb')) \
                AND hex(pubkey) LIKE '10%'";
    assert_eq!(count(&db, used), 1);
    assert_eq!(count(&db, "invite WHERE used_at IS NOT NULL"), 1);
    let device = db.device(NEW).unwrap().unwrap();
    assert!(device.account == id(0x10) && !device.revoked);
    assert_eq!(device.state, AccountState::Invited);

    // The same body is done, whatever became of the device; another is refused.
    revoke(&db, NEW);
    refused(&db, &Ok(Ok(())), || join(NEW, NOW));
    refused(&db, &Ok(Err(JoinRefusal::InviteUsed)), || {
        joining.first_device(DeviceId([8; 16]), &AIK, &[0xbc; 32], NOW)
    });
    refuse(JoinRefusal::NoInvite, NEW, OVER);
    assert!(revoked(&db, NEW));
}

#[test]
fn an_account_is_activated_once_its_invite_is_used() {
    let dir = Dir::new();
    let db = people(&dir);
    invited(&db, 0x10, Role::Member);
    invited(&db, 0x11, Role::Member);
    let joining = Joining::new(&db, id(0x10));
    let forbidden = Ok(Err(JoinRefusal::Forbidden));
    refused(&db, &forbidden, || joining.activate(NOW));
    refused(&db, &forbidden, || {
        Joining::new(&db, id(0x99)).activate(NOW)
    });
    // Active, and never invited.
    refused(&db, &forbidden, || Joining::new(&db, BEN).activate(NOW));

    assert_eq!(joining.first_device(NEW, &AIK, &BODY, NOW), Ok(Ok(())));
    // Also after the invite ran out.
    assert_eq!(joining.activate(OVER + 5), Ok(Ok(())));
    let (_, state, key, updated) = stored(&db, id(0x10)).unwrap();
    assert_eq!(
        (&*state, key, updated),
        ("active", Some(AIK.into()), OVER + 5)
    );
    assert_eq!(stored(&db, id(0x11)).unwrap().1, "invited");
    refused(&db, &Ok(Ok(())), || joining.activate(OVER + 9));

    for (state, why) in [
        ("suspended", JoinRefusal::Suspended),
        ("offboarding", JoinRefusal::Forbidden),
        ("deleted", JoinRefusal::Forbidden),
    ] {
        run(
            &db,
            &format!("UPDATE account SET state='{state}' WHERE login='login-16@example.org'"),
        );
        refused(&db, &Ok(Err(why)), || joining.activate(NOW));
    }
}

/// `n` more devices of Anna's, from 0x40 on.
fn devices(db: &SystemDb, n: u8) {
    for device in 0x40..0x40 + n {
        let added = Joining::new(db, ANNA).further_device(ANNAS, DeviceId([device; 16]));
        assert_eq!(added, Ok(Ok(())), "{device}");
    }
}

#[test]
fn a_registered_device_approves_a_further_one() {
    let dir = Dir::new();
    let db = people(&dir);
    let annas = Joining::new(&db, ANNA);
    let refuse = |why, by, device| {
        refused(&db, &Ok(Err(why)), || annas.further_device(by, device));
    };
    refuse(JoinRefusal::Forbidden, BENS, NEW);
    refuse(JoinRefusal::Forbidden, UNKNOWN, NEW);
    refuse(JoinRefusal::DeviceExists, ANNAS, BENS);

    assert_eq!(annas.further_device(ANNAS, NEW), Ok(Ok(())));
    let device = db.device(NEW).unwrap().unwrap();
    assert!(device.account == ANNA && !device.revoked);
    refused(&db, &Ok(Ok(())), || annas.further_device(ANNAS, NEW));

    // Three are there. The 16th joins, the 17th does not, and one that is there is done all the same.
    devices(&db, 13);
    refuse(JoinRefusal::TooManyDevices, ANNAS, UNKNOWN);
    refused(&db, &Ok(Ok(())), || annas.further_device(ANNAS, NEW));
    // A revoked one makes room, comes back never, and approves nothing.
    revoke(&db, NEW);
    refuse(JoinRefusal::DeviceExists, ANNAS, NEW);
    refuse(JoinRefusal::Forbidden, NEW, UNKNOWN);
    assert_eq!(annas.further_device(ANNAS, UNKNOWN), Ok(Ok(())));

    for (state, why) in [
        ("invited", JoinRefusal::Forbidden),
        ("suspended", JoinRefusal::Suspended),
    ] {
        run(
            &db,
            &format!("UPDATE account SET state='{state}' WHERE login='anna'"),
        );
        refuse(why, ANNAS, UNKNOWN);
        let one = DeviceId([0x77; 16]);
        refused(&db, &Ok(Err(why)), || annas.recovered_device(one, &[ANNAS]));
    }
}

#[test]
fn a_recovery_adds_one_device_and_revokes_the_others() {
    let dir = Dir::new();
    let db = people(&dir);
    devices(&db, 14);
    let annas = Joining::new(&db, ANNA);
    let recover = |device, revoke: &[DeviceId]| annas.recovered_device(device, revoke);
    let refuse = |why, device, revoke: &[DeviceId]| {
        refused(&db, &Ok(Err(why)), || recover(device, revoke));
    };
    let exists = JoinRefusal::DeviceExists;
    // The number that is left counts, and what was revoked on the way comes back with the refusal.
    refuse(JoinRefusal::TooManyDevices, NEW, &[]);
    refuse(JoinRefusal::TooManyDevices, NEW, &[UNKNOWN, BENS]);
    refuse(exists, NEW, &[ANNAS, NEW]);
    refuse(exists, BENS, &[ANNAS]);
    // Her own already, with something left to revoke: not the same call again.
    refuse(exists, ANNAS, &[ANNAS_OTHER]);

    // One of hers, one that only the other databases know, and one of Ben's, which stays.
    let old = [ANNAS, UNKNOWN, BENS];
    assert_eq!(recover(NEW, &old), Ok(Ok(())));
    assert!(!revoked(&db, NEW) && !revoked(&db, ANNAS_OTHER) && !revoked(&db, BENS));
    assert!(revoked(&db, ANNAS) && revoked(&db, UNKNOWN));
    assert!(db.device(UNKNOWN).unwrap().unwrap().account == ANNA);
    assert!(db.device(BENS).unwrap().unwrap().account == BEN);
    refused(&db, &Ok(Ok(())), || recover(NEW, &old));
    // No revoked id becomes usable, by whatever call.
    refuse(exists, ANNAS, &[]);
    refused(&db, &Ok(Err(exists)), || annas.further_device(NEW, UNKNOWN));
    refused(&db, &Ok(Err(exists)), || {
        Joining::new(&db, BEN).further_device(BENS, UNKNOWN)
    });
}

#[test]
fn completion_is_account_scoped_and_survives_revocation() {
    let dir = Dir::new();
    let db = people(&dir);
    let annas = Joining::new(&db, ANNA);
    let bens = Joining::new(&db, BEN);
    assert_eq!(annas.recovery_completed(NEW), Ok(false));
    assert_eq!(annas.recovered_device(ANNAS, &[]), Ok(Ok(())));
    assert_eq!(annas.recovery_completed(ANNAS), Ok(false));

    assert_eq!(annas.recovered_device(NEW, &[UNKNOWN]), Ok(Ok(())));
    assert_eq!(annas.recovery_completed(NEW), Ok(true));
    assert_eq!(bens.recovery_completed(NEW), Ok(false));
    assert_eq!(annas.recovery_completed(UNKNOWN), Ok(false));
    assert_eq!(revoke(&db, NEW), Revoked::Now);
    assert!(revoked(&db, NEW) && revoked(&db, UNKNOWN));
    drop(db);

    let db = SystemDb::open(&dir.file()).unwrap();
    let annas = Joining::new(&db, ANNA);
    assert_eq!(annas.recovery_completed(NEW), Ok(true));
    assert_eq!(annas.recovery_completed(UNKNOWN), Ok(false));
    assert_eq!(
        annas.recovered_device(UNKNOWN, &[]),
        Ok(Err(JoinRefusal::DeviceExists))
    );
    assert!(revoked(&db, UNKNOWN));
}

/// SCR-101, point 4: 0 to 16 ids.
#[test]
fn a_recovery_revokes_at_most_16_ids() {
    let dir = Dir::new();
    let db = people(&dir);
    let annas = Joining::new(&db, ANNA);
    let ids: Vec<_> = (0x40..0x40 + 17).map(|n| DeviceId([n; 16])).collect();
    refused(&db, &Ok(Err(JoinRefusal::Shape)), || {
        annas.recovered_device(NEW, &ids)
    });
    // Before the state is looked at.
    refused(&db, &Ok(Err(JoinRefusal::Shape)), || {
        Joining::new(&db, id(0x99)).recovered_device(NEW, &ids)
    });
    assert_eq!(annas.recovered_device(NEW, &ids[..16]), Ok(Ok(())));
    assert_eq!(count(&db, "device_index WHERE revoked=1"), 16);
}

#[test]
fn new_recovery_confirms_only_its_own_revoked_candidate_positions() {
    let dir = Dir::new();
    let db = people(&dir);
    let annas = Joining::new(&db, ANNA);
    assert_eq!(revoke(&db, ANNAS_OTHER), Revoked::Now);
    assert_eq!(revoke(&db, BENS), Revoked::Now);
    let unconfirmed = DeviceId([0x55; 16]);
    run(
        &db,
        "CREATE TRIGGER ignore_one_candidate BEFORE INSERT ON device_index
         WHEN NEW.device_id = X'55555555555555555555555555555555'
         BEGIN
             SELECT RAISE(IGNORE);
         END;",
    );
    let candidates = [BENS, ANNAS_OTHER, ANNAS, CARAS, UNKNOWN, ANNAS, unconfirmed];
    assert_eq!(
        annas.recovered_device_with_confirmations(NEW, &candidates),
        Ok(Ok(0b11_0110))
    );
    assert!(revoked(&db, ANNAS) && revoked(&db, UNKNOWN));
    assert!(!revoked(&db, CARAS));
    assert!(db.device(unconfirmed).unwrap().is_none());
    assert!(annas.recovery_completed(NEW).unwrap());
    refused(&db, &Ok(Ok(0)), || {
        annas.recovered_device_with_confirmations(NEW, &candidates)
    });
    let fresh = DeviceId([0x77; 16]);
    refused(&db, &Ok(Err(JoinRefusal::DeviceExists)), || {
        annas.recovered_device_with_confirmations(NEW, &[ANNAS_OTHER, fresh])
    });
    assert!(db.device(fresh).unwrap().is_none());
}

#[test]
fn recovery_confirmation_uses_all_sixteen_positions() {
    let dir = Dir::new();
    let db = people(&dir);
    let annas = Joining::new(&db, ANNA);
    let mut candidates = vec![BENS; 17];
    candidates[15] = UNKNOWN;
    refused(&db, &Ok(Err(JoinRefusal::Shape)), || {
        annas.recovered_device_with_confirmations(NEW, &candidates)
    });
    assert_eq!(
        annas.recovered_device_with_confirmations(NEW, &candidates[..16]),
        Ok(Ok(1 << 15))
    );
}

#[test]
fn failed_recovery_commit_yields_no_confirmation_and_rolls_back() {
    let dir = Dir::new();
    let db = people(&dir);
    let annas = Joining::new(&db, ANNA);
    run(
        &db,
        "CREATE TABLE recovery_commit_test(
            account_uuid BLOB REFERENCES account(uuid) DEFERRABLE INITIALLY DEFERRED
         );
         CREATE TRIGGER fail_recovery_commit AFTER INSERT ON device_index
         WHEN NEW.recovery_completed = 1
         BEGIN
             INSERT INTO recovery_commit_test VALUES(zeroblob(16));
         END;",
    );
    refused(&db, &true, || {
        annas
            .recovered_device_with_confirmations(NEW, &[ANNAS, UNKNOWN])
            .is_err()
    });
    assert!(!annas.recovery_completed(NEW).unwrap());
    assert_eq!(count(&db, "recovery_commit_test"), 0);
    run(&db, "DROP TRIGGER fail_recovery_commit");
    assert_eq!(
        annas.recovered_device_with_confirmations(NEW, &[ANNAS, UNKNOWN]),
        Ok(Ok(0b11))
    );
}

fn install() -> Install {
    Install {
        id: [1; 16],
        name: "Example home".into(),
        identity_pub: [2; 32],
        access_mode: AccessMode::Tailnet,
        created: 5,
    }
}

#[test]
fn the_install_is_written_once() {
    let dir = Dir::new();
    let init = Founding::create(&dir.file(), 5).unwrap();
    for name in [
        String::new(),
        "a".repeat(65),
        "a\nb".into(),
        "a\u{7f}".into(),
    ] {
        let bad = Install { name, ..install() };
        refused(&init.0, &Ok(Err(InstallRefusal::Name)), || {
            init.write_install(&bad)
        });
    }
    assert_eq!(init.write_install(&install()), Ok(Ok(())));
    let row: (Vec<u8>, String, Vec<u8>, String, i64) = lock(&init.0.writer)
        .query_row("SELECT * FROM install", [], |row| row.try_into())
        .unwrap();
    let expected = (
        vec![1; 16],
        "Example home".into(),
        vec![2; 32],
        "tailnet".into(),
        5,
    );
    assert_eq!(row, expected);
    refused(&init.0, &Ok(Ok(())), || init.write_install(&install()));
    for change in [
        |new: &mut Install| new.id = [9; 16],
        |new: &mut Install| new.name = "Other".into(),
        |new: &mut Install| new.identity_pub = [9; 32],
        |new: &mut Install| new.access_mode = AccessMode::Public,
        |new: &mut Install| new.created = 6,
    ] {
        let mut other = install();
        change(&mut other);
        refused(&init.0, &Ok(Err(InstallRefusal::Another)), || {
            init.write_install(&other)
        });
    }
    drop(init);
    let init = Founding::open(&dir.file()).unwrap();
    assert_eq!(init.write_install(&install()), Ok(Ok(())));

    let dir = Dir::new();
    let init = Founding::create(&dir.file(), 5).unwrap();
    let public = Install {
        name: "a".repeat(64),
        access_mode: AccessMode::Public,
        ..install()
    };
    assert_eq!(init.write_install(&public), Ok(Ok(())));
    assert_eq!(count(&init.0, "install WHERE access_mode='public'"), 1);
}

#[test]
fn reading_the_install_after_reopen_preserves_its_metadata_and_files() {
    for (access_mode, name, created) in [
        (AccessMode::Tailnet, "a".to_owned(), i64::MIN),
        (AccessMode::Public, "é".repeat(32), i64::MAX),
    ] {
        let dir = Dir::new();
        drop(Founding::create(&dir.file(), NOW).unwrap());
        let init = Founding::open(&dir.file()).unwrap();
        let before = contents(&dir);
        assert!(matches!(init.read_install(), Ok(None)));
        assert!(
            contents(&dir) == before,
            "reading an empty install changed a file"
        );

        let expected = Install {
            id: *b"install-id-12345",
            identity_pub: *b"0123456789abcdefghijklmnopqrstuv",
            access_mode,
            name,
            created,
        };
        assert_eq!(init.write_install(&expected), Ok(Ok(())));
        drop(init);

        let init = Founding::open(&dir.file()).unwrap();
        let before_rows = all(&init.0);
        let before_files = contents(&dir);
        let stored = init.read_install().unwrap().unwrap();
        assert!(
            stored == expected,
            "the install metadata changed after reopen"
        );
        assert!(
            contents(&dir) == before_files,
            "reading the install changed a file"
        );
        assert!(
            all(&init.0) == before_rows,
            "reading the install changed a row"
        );
        refused(&init.0, &Ok(Ok(())), || init.write_install(&stored));
        let new_time = Install {
            created: NOW,
            ..stored
        };
        refused(&init.0, &Ok(Err(InstallRefusal::Another)), || {
            init.write_install(&new_time)
        });
    }
}

#[test]
fn reading_the_install_refuses_each_malformed_field() {
    for (column, value) in [
        ("id", "NULL"),
        ("id", "zeroblob(15)"),
        ("id", "'0123456789abcdef'"),
        ("name", "x'61'"),
        ("name", "''"),
        ("name", "printf('%065d', 0)"),
        ("name", "char(97, 133)"),
        ("name", "CAST(x'61ff' AS TEXT)"),
        ("identity_pub", "zeroblob(33)"),
        ("identity_pub", "printf('%032d', 0)"),
        ("access_mode", "'other'"),
        ("access_mode", "x'7461696c6e6574'"),
        ("created", "5.5"),
        ("created", "'unknown'"),
    ] {
        let dir = Dir::new();
        let init = Founding::create(&dir.file(), NOW).unwrap();
        assert_eq!(init.write_install(&install()), Ok(Ok(())));
        run(
            &init.0,
            &format!(
                "PRAGMA ignore_check_constraints=ON; UPDATE main.install SET {column}={value}"
            ),
        );
        drop(init);

        let init = Founding::open(&dir.file()).unwrap();
        let before = contents(&dir);
        assert_eq!(
            init.read_install().err(),
            Some(SystemError::DamagedRow),
            "{column}"
        );
        assert!(
            contents(&dir) == before,
            "reading a malformed install changed a file"
        );
    }
}

#[test]
fn reading_the_install_refuses_two_valid_rows() {
    let dir = Dir::new();
    let init = Founding::create(&dir.file(), NOW).unwrap();
    assert_eq!(init.write_install(&install()), Ok(Ok(())));
    run(
        &init.0,
        "INSERT INTO main.install VALUES(zeroblob(16),'other',zeroblob(32),'public',5)",
    );
    drop(init);

    let init = Founding::open(&dir.file()).unwrap();
    let before = contents(&dir);
    assert_eq!(init.read_install().err(), Some(SystemError::DamagedRow));
    assert!(
        contents(&dir) == before,
        "reading two install rows changed a file"
    );
}

#[test]
fn reading_the_install_reports_a_redacted_database_error() {
    let dir = Dir::new();
    let init = Founding::create(&dir.file(), NOW).unwrap();
    run(&init.0, "DROP TABLE main.install");
    drop(init);

    let init = Founding::open(&dir.file()).unwrap();
    let before = contents(&dir);
    let error = init.read_install().err().unwrap();
    assert_eq!(
        error,
        SystemError::Database(crate::Error::Sqlite { code: 1 })
    );
    assert_eq!(error.to_string(), "SQLite failed with code 1");
    assert!(
        contents(&dir) == before,
        "the database read failure changed a file"
    );
}

/// SCR-070, test 8.
#[test]
fn a_first_owner_who_was_never_activated_is_replaced() {
    for used in [false, true] {
        let dir = Dir::new();
        let init = emptied(&dir);
        let db = &init.0;
        refused(db, &Ok(Ok(OwnerRemoved::Nobody)), || init.remove_owner(NOW));
        let mut first = invite(0x10, Role::Member);
        for (change, why) in [
            (
                NewInvite {
                    has_folder: true,
                    ..first.clone()
                },
                InviteRefusal::Account,
            ),
            (
                NewInvite {
                    login: String::new(),
                    ..first.clone()
                },
                InviteRefusal::Login,
            ),
        ] {
            refused(db, &Ok(Err(why)), || init.invite_owner(&change, NOW));
        }
        assert_eq!(init.invite_owner(&first, NOW), Ok(Ok(OVER)));
        assert_eq!(stored(db, id(0x10)).unwrap().0, "owner");
        assert_eq!(count(db, "invite WHERE created_by IS NULL"), 1);
        first.account = id(0x11);
        refused(db, &Ok(Err(InviteRefusal::Forbidden)), || {
            init.invite_owner(&first, NOW)
        });

        let stranger = Joining::new(db, id(0x10));
        if used {
            assert_eq!(stranger.first_device(NEW, &AIK, &BODY, NOW), Ok(Ok(())));
        }
        let expected = if used {
            OwnerRemoved::Used
        } else {
            OwnerRemoved::Unused
        };
        assert_eq!(init.remove_owner(NOW), Ok(Ok(expected)));
        assert_eq!(rows(db), Vec::<Vec<Value>>::new());
        assert_eq!(count(db, "invite"), 0);
        assert_eq!(count(db, "address"), 0);
        refused(db, &Ok(Err(JoinRefusal::Forbidden)), || {
            stranger.activate(NOW)
        });
        refused(db, &Ok(Ok(OwnerRemoved::Nobody)), || init.remove_owner(NOW));

        assert_eq!(
            init.invite_owner(&invite(0x12, Role::Owner), NOW),
            Ok(Ok(OVER))
        );
        let owner = Joining::new(db, id(0x12));
        assert_eq!(owner.first_device(NEW, &AIK, &BODY, NOW), Ok(Ok(())));
        assert_eq!(owner.activate(NOW), Ok(Ok(())));
        assert_eq!(
            log(db),
            [
                told(None, "inviteMade", id(0x10), &[3]),
                told(None, "inviteWithdrawn", id(0x10), &[]),
                told(None, "inviteMade", id(0x12), &[3]),
            ]
        );
        refused(db, &Ok(Err(InviteRefusal::Forbidden)), || {
            init.remove_owner(NOW)
        });
    }
}

/// One account in any other state is enough, also in one that nobody knows.
#[test]
fn an_install_that_lives_keeps_its_first_owner() {
    for state in ["active", "suspended", "offboarding", "deleted", "x"] {
        let dir = Dir::new();
        let init = emptied(&dir);
        assert_eq!(
            init.invite_owner(&invite(0x10, Role::Owner), NOW),
            Ok(Ok(OVER))
        );
        damage(
            &init.0,
            &format!("INSERT INTO account VALUES(x'01','other','member','{state}',1,1,NULL,1)"),
        );
        refused(&init.0, &Ok(Err(InviteRefusal::Forbidden)), || {
            init.remove_owner(NOW)
        });
    }
}

/// No call makes this: an invite of an owner who was never active. The other account is not taken for the owner.
#[test]
fn only_the_first_owner_is_removed() {
    let dir = Dir::new();
    let init = emptied(&dir);
    let made = init.invite_owner(&invite(0x10, Role::Owner), NOW);
    assert_eq!(made, Ok(Ok(OVER)));
    run(
        &init.0,
        "INSERT INTO account VALUES(zeroblob(16),'other','owner','invited',1,1,NULL,1); \
         INSERT INTO invite SELECT zeroblob(16),zeroblob(32),account_uuid,1,NULL,NULL FROM invite",
    );
    let before = all(&init.0);
    // The reference of the other invite stops it.
    assert!(init.remove_owner(NOW).is_err());
    assert!(all(&init.0) == before, "a row changed");
}

/// SCR-003, part a: `remove_owner` removes the primary address only. An alias, which no call makes, stops the call
/// by its reference.
#[test]
fn a_first_owner_with_an_alias_is_not_removed() {
    let dir = Dir::new();
    let init = emptied(&dir);
    let made = init.invite_owner(&invite(0x10, Role::Owner), NOW);
    assert_eq!(made, Ok(Ok(OVER)));
    alias(&init.0, 0x10);
    assert_eq!(count(&init.0, "address"), 2);
    let before = all(&init.0);
    assert!(init.remove_owner(NOW).is_err());
    assert!(all(&init.0) == before, "a row changed");
}

/// Which call a child makes and at which step it stops, as `<step>:<call>:<directory>`.
const CHILD: &str = "SYSTEM_JOINING_CRASH";

/// Each call, and how many steps it has.
const CALLS: [(&str, usize); 9] = [
    ("found", 9),
    ("invites", 10),
    ("first", 5),
    ("activate", 3),
    ("further", 3),
    ("recover", 5),
    ("install", 3),
    ("owner", 6),
    ("replace", 7),
];

/// What the call finds.
fn before(dir: &Dir, call: &str) {
    if matches!(call, "found" | "install") {
        drop(Founding::create(&dir.file(), 5).unwrap());
        return;
    }
    if matches!(call, "owner" | "replace") {
        let init = emptied(dir);
        if call == "replace" {
            init.invite_owner(&invite(0x10, Role::Owner), NOW)
                .unwrap()
                .unwrap();
            let stranger = Joining::new(&init.0, id(0x10));
            assert_eq!(stranger.first_device(NEW, &AIK, &BODY, NOW), Ok(Ok(())));
        }
        return;
    }
    let db = people(dir);
    invited(&db, 0x10, Role::Member);
    if call == "activate" {
        let joining = Joining::new(&db, id(0x10));
        assert_eq!(joining.first_device(NEW, &AIK, &BODY, NOW), Ok(Ok(())));
    }
}

/// Makes the call, which must be done.
fn act(db: SystemDb, call: &str, step: &mut dyn FnMut()) -> SystemDb {
    let invited = Joining::new(&db, id(0x10));
    let annas = Joining::new(&db, ANNA);
    match call {
        "invites" => {
            let new = [invite(0x11, Role::Member)];
            let set = anna(&db).set_invites_in_steps(&new, &[id(0x10)], NOW, |_, _| true, step);
            assert_eq!(set, Ok(()));
        }
        "first" => assert_eq!(
            invited.first_device_in_steps(NEW, &AIK, &BODY, NOW, step),
            Ok(Ok(()))
        ),
        "activate" => assert_eq!(invited.activate_in_steps(NOW, step), Ok(Ok(()))),
        "further" => assert_eq!(annas.further_device_in_steps(ANNAS, NEW, step), Ok(Ok(()))),
        "recover" => {
            let old = [ANNAS, UNKNOWN];
            assert_eq!(annas.recovered_device_in_steps(NEW, &old, step), Ok(Ok(())));
        }
        _ => {
            let init = Founding(db);
            match call {
                "found" => {
                    let domains = names(&["example.org", "example.net"]);
                    let made = init.found_in_steps(&dir_key(), &domains, &founder(), NOW, step);
                    assert_eq!(made, Ok(Ok(OVER)));
                }
                "install" => {
                    assert_eq!(init.write_install_in_steps(&install(), step), Ok(Ok(())));
                }
                "owner" => {
                    let new = invite(0x10, Role::Owner);
                    assert_eq!(init.invite_owner_in_steps(&new, NOW, step), Ok(Ok(OVER)));
                }
                _ => {
                    let removed = init.remove_owner_in_steps(NOW, step);
                    assert_eq!(removed, Ok(Ok(OwnerRemoved::Used)));
                }
            }
            return init.0;
        }
    }
    db
}

/// Stops a process after every step of every call that changes something. The call is there whole or not at all; made
/// again where it was lost, it ends as an unbroken one. A stopped process is not a power cut.
#[test]
fn a_crash_at_any_step_leaves_a_whole_call_or_none() {
    if let Ok(value) = std::env::var(CHILD) {
        let mut parts = value.splitn(3, ':');
        let mut next = || parts.next().unwrap();
        let mut left: usize = next().parse().unwrap();
        let call = next();
        let db = SystemDb::open(&PathBuf::from(next()).join("system.db")).unwrap();
        act(db, call, &mut || {
            if left == 0 {
                std::process::abort();
            }
            left -= 1;
        });
        return;
    }
    for (call, steps) in CALLS {
        let dir = Dir::new();
        before(&dir, call);
        let db = SystemDb::open(&dir.file()).unwrap();
        let old = all(&db);
        let new = all(&act(db, call, &mut || {}));
        assert!(old != new, "{call}");

        for step in 0..=steps {
            let at = format!("{call}, step {step}");
            let dir = Dir::new();
            before(&dir, call);
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "system::tests::joining::a_crash_at_any_step_leaves_a_whole_call_or_none",
                    "--exact",
                ])
                .env(CHILD, format!("{step}:{call}:{}", dir.0.to_str().unwrap()))
                .output()
                .unwrap();
            // The last child comes to its end, so no step is left out.
            let signal = (step < steps).then_some(6);
            assert_eq!(output.status.signal(), signal, "{at}: {output:?}");
            assert_eq!(output.status.success(), step == steps, "{at}");

            // The last step comes after the commit.
            let done = step + 1 >= steps;
            let db = SystemDb::open(&dir.file()).unwrap();
            assert!(
                all(&db) == if done { new.clone() } else { old.clone() },
                "{at}"
            );
            assert!(matches!(db.check_chain(), Ok(Chain::Whole(_))), "{at}");
            if !done {
                assert!(all(&act(db, call, &mut || {})) == new, "{at}");
            }
        }
    }
}

/// Not a check: prints what the calls cost with 250 accounts, 1,000 devices and 64 invites.
/// `cargo test -p inkfold-tenancy --release -- --ignored --nocapture the_cost_of_joining`
#[test]
#[ignore = "a measurement"]
fn the_cost_of_joining() {
    let time = |what: &str, call: &mut dyn FnMut()| {
        let start = std::time::Instant::now();
        call();
        println!("{what}: {:?}", start.elapsed());
    };
    let dir = Dir::new();
    let db = people(&dir);
    run(
        &db,
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<247) \
         INSERT INTO account SELECT randomblob(16),'m'||i,'member','active',1,1,NULL,1 FROM n; \
         INSERT INTO device_index(device_id, account_uuid, cert_serial, revoked) SELECT randomblob(16),uuid,NULL,0 FROM account, (VALUES(1),(2),(3),(4)) WHERE login LIKE 'm%'",
    );
    time("64 invites, one call each", &mut || {
        for n in 0x10..0x10 + 64 {
            invited(&db, n, Role::Member);
        }
    });
    time("find by key", &mut || {
        assert!(db.invite(&[0x10; 32], NOW).unwrap().is_some());
    });
    let joining = Joining::new(&db, id(0x10));
    time("first device", &mut || {
        joining
            .first_device(NEW, &AIK, &BODY, NOW)
            .unwrap()
            .unwrap();
    });
    time("activate", &mut || joining.activate(NOW).unwrap().unwrap());
    time("one invite that removes 63", &mut || {
        make(&anna(&db), &invite(0x90, Role::Member), OVER)
            .unwrap()
            .unwrap();
    });
    assert_eq!(count(&db, "invite"), 2);
    drop(db);
    println!("{} bytes", fs::metadata(dir.file()).unwrap().len());
}

/// Numbers that look random and are the same in each run (`SplitMix64`).
struct Drawn(u64);

impl Drawn {
    fn below(&mut self, end: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut n = self.0;
        n = (n ^ (n >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        n = (n ^ (n >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        usize::try_from((n ^ (n >> 31)) % u64::try_from(end).unwrap()).unwrap()
    }
}

/// The number of the domain and the HMAC of the primary address of an account.
fn address_of(db: &SystemDb, AccountId(id): AccountId) -> (i64, Vec<u8>) {
    lock(&db.writer)
        .query_row(
            "SELECT domain_id, hmac_addr FROM address WHERE account_uuid=?1 AND kind='primary' AND state='active' \
             AND allowlist_hmac IS NULL",
            [id],
            |row| row.try_into(),
        )
        .unwrap()
}

/// SCR-003, part a, test 1.
#[test]
fn a_login_is_a_full_address_in_a_domain_of_the_install() {
    let dir = Dir::new();
    let db = people(&dir);
    run(
        &db,
        "INSERT INTO domain VALUES(2,'example.net','disabled','')",
    );
    let cara = InviteScope::new(&db, CARA, CARAS);
    let long = format!("{}@example.org", "a".repeat(255 - 12));
    let mut new = invite(0x10, Role::Member);
    for login in [
        "anna",
        "Anna@example.org",
        "anna@Example.org",
        "anna+x@example.org",
        "anna@other.example",
        "anna@",
        "@example.org",
        ".anna@example.org",
        "anna.@example.org",
        "an..na@example.org",
        "an@na@example.org",
        "anna@@example.org",
        "\u{e9}nna@example.org",
        "an na@example.org",
        long.as_str(),
    ] {
        new.login = login.to_owned();
        refused(&db, &Ok(Err(InviteRefusal::Login)), || {
            make(&cara, &new, NOW)
        });
    }
    // Two domains, two accounts; and a domain in any state.
    let mut drawn = Drawn(7);
    let mut logins = names(&["anna@example.org", "anna@example.net", "an.na@example.org"]);
    let letters = b"abcxyz019!#$%&'*-/=?^_`{|}~";
    for n in 0..40 {
        let mut local = format!("{n}.");
        for _ in 0..=drawn.below(30) {
            local.push(char::from(letters[drawn.below(letters.len())]));
        }
        logins.push(format!(
            "{local}@example.{}",
            ["org", "net"][drawn.below(2)]
        ));
    }
    for (n, login) in (0x10..).zip(&logins) {
        let new = NewInvite {
            login: login.clone(),
            ..invite(n, Role::Member)
        };
        assert_eq!(make(&cara, &new, NOW), Ok(Ok(OVER)), "{login}");
        let (local, domain) = login.split_once('@').unwrap();
        let domains = ["example.org", "example.net"];
        let hmac = row_key(&DIR_KEY, &domains, local.as_bytes(), domain.as_bytes()).unwrap();
        let number = if domain == "example.org" { 1 } else { 2 };
        assert_eq!(address_of(&db, id(n)), (number, hmac.to_vec()), "{login}");
    }
}

/// SCR-003, part a, test 2. That there is no half of the two after a crash is in the crash test below.
#[test]
fn an_address_goes_with_its_invite_and_its_login_can_be_invited_again() {
    let dir = Dir::new();
    let db = people(&dir);
    let gone = |n: u8| {
        for table in ["account", "address", "invite"] {
            let column = if table == "account" {
                "uuid"
            } else {
                "account_uuid"
            };
            let what = format!(
                "{table} WHERE {column}=x'{}'",
                format!("{n:02x}").repeat(16)
            );
            assert_eq!(count(&db, &what), 0, "{what}");
        }
    };
    let again = |n: u8, login: String| NewInvite {
        login,
        ..invite(n, Role::Member)
    };
    // Withdrawn.
    invited(&db, 0x10, Role::Member);
    assert_eq!(withdraw(&anna(&db), id(0x10), NOW), Ok(()));
    gone(0x10);
    assert_eq!(
        make(&anna(&db), &again(0x11, login(0x10)), NOW),
        Ok(Ok(OVER))
    );
    // Run out: the next invite removes it.
    assert_eq!(
        make(&anna(&db), &again(0x12, "b@example.org".into()), OVER),
        Ok(Ok(OVER + 100))
    );
    gone(0x11);
    // An active account keeps its address.
    let joining = Joining::new(&db, id(0x12));
    assert_eq!(joining.first_device(NEW, &AIK, &BODY, OVER), Ok(Ok(())));
    assert_eq!(joining.activate(OVER), Ok(Ok(())));
    let address = address_of(&db, id(0x12));
    assert_eq!(
        make(&anna(&db), &again(0x13, login(0x10)), OVER + 500),
        Ok(Ok(OVER + 600))
    );
    refused(&db, &Err(InviteRefusal::Forbidden), || {
        withdraw(&anna(&db), id(0x12), OVER)
    });
    assert_eq!(address_of(&db, id(0x12)), address);
}

/// An address beside the primary one, which no call makes.
fn alias(db: &SystemDb, n: u8) {
    run(
        db,
        &format!(
            "INSERT INTO address SELECT randomblob(32),1,uuid,'alias','active',NULL FROM account WHERE login='{}'",
            login(n)
        ),
    );
}

/// SCR-003, part a: each account differs in one thing from one whose address the clean-up takes.
#[test]
fn the_clean_up_takes_the_address_of_no_account_that_stays() {
    let dir = Dir::new();
    let db = people(&dir);
    for n in [0x10, 0x11, 0x12, 0x13, 0x14] {
        invited(&db, n, Role::Member);
    }
    let of = |n: u8| {
        format!(
            "account_uuid=(SELECT uuid FROM account WHERE login='{}')",
            login(n)
        )
    };
    // Used, without a device.
    run(
        &db,
        &format!(
            "UPDATE invite SET used_at=1, used_sha256=zeroblob(32) WHERE {}",
            of(0x10)
        ),
    );
    // Not invited.
    run(
        &db,
        &format!(
            "UPDATE account SET state='active' WHERE login='{}'",
            login(0x11)
        ),
    );
    // With a device.
    run(
        &db,
        &format!(
            "INSERT INTO device_index(device_id, account_uuid) SELECT zeroblob(16), uuid FROM account WHERE login='{}'",
            login(0x12)
        ),
    );
    alias(&db, 0x13);
    assert_eq!(count(&db, "address"), 6);
    invited_at(&db, 0x20, OVER);
    for (n, addresses) in [(0x10, 1), (0x11, 1), (0x12, 1), (0x13, 2), (0x14, 0)] {
        let what = format!(
            "address WHERE account_uuid=x'{}'",
            format!("{n:02x}").repeat(16)
        );
        assert_eq!(count(&db, &what), addresses, "{n}");
    }
}

fn invited_at(db: &SystemDb, n: u8, now: i64) {
    assert_eq!(
        make(&anna(db), &invite(n, Role::Member), now),
        Ok(Ok(now + 100))
    );
}

/// SCR-003, part a: an invite goes only with exactly one row of each of the three.
#[test]
fn an_invite_without_its_one_address_or_with_two_is_not_withdrawn() {
    let dir = Dir::new();
    let db = people(&dir);
    invited(&db, 0x10, Role::Member);
    invited(&db, 0x11, Role::Member);
    alias(&db, 0x10);
    run(
        &db,
        &format!(
            "DELETE FROM address WHERE account_uuid=(SELECT uuid FROM account WHERE login='{}')",
            login(0x11)
        ),
    );
    for target in [id(0x10), id(0x11)] {
        refused(&db, &Err(InviteRefusal::Forbidden), || {
            withdraw(&anna(&db), target, NOW)
        });
    }
}

/// SCR-003, part a, decision 2.
#[test]
fn inv_11_a_reserved_name_is_for_an_owner_and_for_init() {
    let dir = Dir::new();
    let db = people(&dir);
    let cara = InviteScope::new(&db, CARA, CARAS);
    let names_of_control = [
        "postmaster",
        "abuse",
        "admin",
        "administrator",
        "hostmaster",
        "webmaster",
        "root",
        "security",
        "mailer-daemon",
    ];
    let long = format!("administrator@{}", "a".repeat(300));
    for (n, name) in (0x10..).zip(names_of_control) {
        let new = NewInvite {
            login: format!("{name}@example.org"),
            ..invite(n, Role::Member)
        };
        for login in [&new.login, &long] {
            let new = NewInvite {
                login: login.clone(),
                ..new.clone()
            };
            refused(&db, &Ok(Err(InviteRefusal::Forbidden)), || {
                make(&cara, &new, NOW)
            });
        }
        assert_eq!(make(&anna(&db), &new, NOW), Ok(Ok(OVER)), "{name}");

        let dir = Dir::new();
        let init = Founding::create(&dir.file(), 5).unwrap();
        let owner = NewInvite {
            login: new.login.clone(),
            ..founder()
        };
        let made = init.found(&dir_key(), &names(&["example.org"]), &owner, NOW);
        assert_eq!(made, Ok(Ok(OVER)), "{name}");
    }
}

/// SCR-003, part a, test 11: the HMAC is taken and the login is free, which no call brings about.
#[test]
fn a_taken_address_with_a_free_login_is_refused_and_holds_up_no_other() {
    let dir = Dir::new();
    let db = people(&dir);
    invited(&db, 0x10, Role::Member);
    run(
        &db,
        &format!(
            "UPDATE account SET login='other@example.org' WHERE login='{}'",
            login(0x10)
        ),
    );
    let taken = NewInvite {
        login: login(0x10),
        ..invite(0x11, Role::Member)
    };
    let set = anna(&db).set_invites(&[taken, invite(0x12, Role::Member)], &[], NOW, |made, _| {
        assert_eq!(made, [Err(InviteRefusal::Login), Ok(OVER)]);
        true
    });
    assert_eq!(set, Ok(()));
}

#[test]
fn can_found_an_empty_database_or_one_with_only_its_install() {
    let dir = Dir::new();
    let init = Founding::create(&dir.file(), NOW).unwrap();
    assert_eq!(init.can_found(), Ok(true));
    assert_eq!(init.write_install(&install()), Ok(Ok(())));
    drop(init);

    let init = Founding::open(&dir.file()).unwrap();
    let before = contents(&dir);
    assert_eq!(init.can_found(), Ok(true));
    assert!(
        contents(&dir) == before,
        "the founding check changed a file"
    );
}

#[test]
fn can_found_is_false_for_any_foundation_row() {
    for (table, insert) in [
        (
            "directory",
            "INSERT INTO main.directory(id, dir_key) VALUES(1, zeroblob(32))",
        ),
        (
            "domain",
            "INSERT INTO main.domain VALUES(1, 'example.org', 'pending', '')",
        ),
        (
            "account",
            "INSERT INTO main.account VALUES(zeroblob(16), 'owner@example.org', 'owner', 'invited', 1, 1, NULL, 1)",
        ),
    ] {
        let dir = Dir::new();
        let init = Founding::create(&dir.file(), NOW).unwrap();
        run(&init.0, insert);
        assert_eq!(init.can_found(), Ok(false), "{table}");
    }
}

#[test]
fn can_found_propagates_a_database_error() {
    let dir = Dir::new();
    let init = Founding::create(&dir.file(), NOW).unwrap();
    run(&init.0, "DROP TABLE main.directory");
    drop(init);

    let init = Founding::open(&dir.file()).unwrap();
    let before = contents(&dir);
    let error = init.can_found().unwrap_err();
    assert_eq!(
        error,
        SystemError::Database(crate::Error::Sqlite { code: 1 })
    );
    assert_eq!(error.to_string(), "SQLite failed with code 1");
    assert!(
        contents(&dir) == before,
        "the failed founding check changed a file"
    );
}

#[test]
fn can_found_true_does_not_override_the_transactional_refusal() {
    let dir = Dir::new();
    let first = Founding::create(&dir.file(), NOW).unwrap();
    assert_eq!(first.can_found(), Ok(true));

    let other = Founding::open(&dir.file()).unwrap();
    assert_eq!(
        other.found(&dir_key(), &names(&["example.org"]), &founder(), NOW),
        Ok(Ok(OVER)),
    );
    refused(&first.0, &Ok(Err(FoundRefusal::Again)), || {
        first.found(&dir_key(), &[], &founder(), NOW)
    });
    assert_eq!(first.can_found(), Ok(false));
}

/// SCR-003, part a, test 5, on `Founding`.
#[test]
fn founding_is_once_and_whole() {
    for domains in [&["example.org"][..], &["example.org", "example.net"]] {
        let dir = Dir::new();
        let init = Founding::create(&dir.file(), 5).unwrap();
        let domains = names(domains);
        let found = |key: u8, domains: &[String], owner: &NewInvite| {
            init.found(&Zeroizing::new([key; 32]), domains, owner, NOW)
        };
        let owner = founder();
        for (bad, why) in [
            (vec![], FoundRefusal::Domains),
            (
                (0..21).map(|n| format!("d{n}.example.org")).collect(),
                FoundRefusal::Domains,
            ),
            (
                names(&["example.org", "example.org"]),
                FoundRefusal::Domains,
            ),
            (
                names(&["example.org", "Example.net"]),
                FoundRefusal::Domains,
            ),
            (names(&["example"]), FoundRefusal::Domains),
        ] {
            refused(&init.0, &Ok(Err(why)), || found(1, &bad, &owner));
        }
        for (owner, why) in [
            (
                NewInvite {
                    login: "owner@other.example".into(),
                    ..founder()
                },
                InviteRefusal::Login,
            ),
            (
                NewInvite {
                    has_folder: true,
                    ..founder()
                },
                InviteRefusal::Account,
            ),
        ] {
            refused(&init.0, &Ok(Err(FoundRefusal::Owner(why))), || {
                found(1, &domains, &owner)
            });
        }
        assert_eq!(found(DIR_KEY[0], &domains, &owner), Ok(Ok(OVER)));
        assert_eq!(count(&init.0, "directory"), 1);
        let stored: i64 = count(
            &init.0,
            "domain WHERE state='pending' AND dkim_selectors=''",
        );
        assert_eq!(stored, i64::try_from(domains.len()).unwrap());

        let other = NewInvite {
            account: id(0x22),
            key: [0x22; 32],
            login: "other@example.org".into(),
            ..founder()
        };
        let longer = names(&["example.org", "example.net", "third.example.org"]);
        let another = names(&["example.net"]);
        for (key, domains, owner) in [
            (DIR_KEY[0], &domains, &owner),
            (DIR_KEY[0], &longer, &owner),
            (DIR_KEY[0], &another, &owner),
            (DIR_KEY[0], &domains, &other),
            (2, &domains, &owner),
            (2, &Vec::new(), &owner),
        ] {
            refused(&init.0, &Ok(Err(FoundRefusal::Again)), || {
                found(key, domains, owner)
            });
        }

        // For `--new-owner-invite`: no domain is made, and the domain of the login must be there.
        assert_eq!(init.remove_owner(NOW), Ok(Ok(OwnerRemoved::Unused)));
        let elsewhere = NewInvite {
            login: "owner@third.example.org".into(),
            ..founder()
        };
        refused(&init.0, &Ok(Err(InviteRefusal::Login)), || {
            init.invite_owner(&elsewhere, NOW)
        });
        assert_eq!(init.invite_owner(&founder(), NOW), Ok(Ok(OVER)));
        assert_eq!(
            count(&init.0, "domain"),
            i64::try_from(domains.len()).unwrap()
        );
    }
    // Any of the three alone is enough.
    for sql in [
        "INSERT INTO directory(id, dir_key) VALUES(1,zeroblob(32))",
        "INSERT INTO domain VALUES(1,'example.net','pending','')",
        "INSERT INTO account VALUES(x'01','other','member','active',1,1,NULL,1)",
    ] {
        let dir = Dir::new();
        let init = Founding::create(&dir.file(), 5).unwrap();
        run(&init.0, sql);
        refused(&init.0, &Ok(Err(FoundRefusal::Again)), || {
            init.found(&dir_key(), &names(&["example.org"]), &founder(), NOW)
        });
    }
}

/// SCR-003, part a, decision 5: without the key nothing is made, and no key is made for it.
#[test]
fn without_the_key_an_invite_is_the_failure_of_the_server() {
    let dir = Dir::new();
    let db = people(&dir);
    invited(&db, 0x10, Role::Member);
    run(&db, "DELETE FROM directory");
    let no_key = Err(AdminError::System(SystemError::NoDirectory));
    let new = invite(0x11, Role::Member);
    refused(&db, &no_key, || make(&anna(&db), &new, NOW));
    // Also when the clean-up would have had something to remove.
    refused(&db, &no_key, || make(&anna(&db), &new, OVER));
    // Who may not make this invite is still told that.
    let cara = InviteScope::new(&db, CARA, CARAS);
    for new in [
        invite(0x11, Role::Owner),
        NewInvite {
            login: "root@example.org".into(),
            ..invite(0x11, Role::Member)
        },
    ] {
        refused(&db, &Ok(Err(InviteRefusal::Forbidden)), || {
            make(&cara, &new, NOW)
        });
    }
    let member = InviteScope::new(&db, BEN, BENS);
    refused(&db, &Err(AdminError::Forbidden), || {
        make(&member, &new, NOW)
    });
    // A withdrawal needs no key.
    assert_eq!(withdraw(&anna(&db), id(0x10), NOW), Ok(()));
    assert_eq!(count(&db, "directory"), 0);

    let dir = Dir::new();
    let init = emptied(&dir);
    run(&init.0, "DELETE FROM directory");
    refused(&init.0, &Err(SystemError::NoDirectory), || {
        init.invite_owner(&founder(), NOW)
    });
}

/// SCR-003, part a, test 11 (INV-7): no error tells a login, an address, the key or an HMAC. That the types which
/// hold them have no `Debug` is held by the compiler.
#[test]
fn inv_7_no_refusal_or_error_holds_a_login_or_the_key() {
    let dir = Dir::new();
    let db = people(&dir);
    let new = NewInvite {
        login: "canary@example.org".into(),
        ..invite(0x10, Role::Member)
    };
    assert_eq!(make(&anna(&db), &new, NOW), Ok(Ok(OVER)));
    let taken = NewInvite {
        account: id(0x11),
        ..new.clone()
    };
    let refusal = make(&anna(&db), &taken, NOW);
    run(&db, "DELETE FROM directory");
    let failed = make(&anna(&db), &taken, NOW);
    let error = SystemError::NoDirectory;
    let told = format!("{refusal:?} {failed:?} {error:?} {error}");
    for secret in ["canary", "example", "17, 17"] {
        assert!(!told.contains(secret), "{told}");
    }
}

/// Card T37e, OP-6: the one read that *create* needs, of the account that the value was made for and no other.
#[test]
fn the_quota_is_that_of_the_account() {
    let dir = Dir::new();
    let db = dir.with_devices_in(&MIGRATIONS);
    run(
        &db,
        "UPDATE account SET quota_bytes=12345 WHERE login='ben'",
    );
    assert_eq!(Joining::new(&db, BEN).quota().unwrap(), Some(12_345));
    assert_ne!(Joining::new(&db, ANNA).quota().unwrap(), Some(12_345));
    assert_eq!(Joining::new(&db, id(0x77)).quota().unwrap(), None);
}
