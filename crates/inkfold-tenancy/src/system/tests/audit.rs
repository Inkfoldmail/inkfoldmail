//! The chain of the table `audit` (SCR-072, change 5).

use inkfold_audit::Head;

use super::super::audit::{append, repeated};
use super::super::budget::Budget;
use super::*;

pub fn entries(db: &SystemDb) -> i64 {
    lock(&db.reader)
        .query_row("SELECT count(*) FROM audit", [], |row| row.get(0))
        .unwrap()
}

fn add(db: &SystemDb, at: i64, actor: Option<AccountId>, target: AccountId, action: Action) {
    let mut writer = lock(&db.writer);
    let transaction = writer.transaction().unwrap();
    append(&transaction, at, actor, target, action).unwrap();
    transaction.commit().unwrap();
}

/// One entry of every action.
fn with_entries(dir: &Dir) -> SystemDb {
    let db = dir.with_devices();
    for action in [
        Action::AccountSuspended,
        Action::AccountReactivated,
        Action::RoleChanged(Role::Member),
        Action::RoleChanged(Role::Admin),
        Action::RoleChanged(Role::Owner),
        Action::QuotaChanged(QuotaLimit::new(5).unwrap()),
    ] {
        add(&db, 7, Some(ANNA), BEN, action);
    }
    assert_eq!(revoke(&db, BENS), Revoked::Now);
    db
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").unwrap();
        text
    })
}

/// The worked example of SCR-072, byte for byte.
#[test]
fn the_worked_example_of_the_request() {
    let dir = Dir::new();
    let db = dir.with_devices();
    let id = |first: u8| AccountId(std::array::from_fn(|i| first + u8::try_from(i).unwrap()));
    let (actor, target) = (Some(id(0)), id(0x10));
    let limit = QuotaLimit::new(5_368_709_120).unwrap();
    add(&db, 1_798_000_000, actor, target, Action::AccountSuspended);
    add(
        &db,
        1_798_000_060,
        actor,
        target,
        Action::QuotaChanged(limit),
    );

    let conn = lock(&db.writer);
    let row = |seq: i64| {
        conn.query_row(
            "SELECT action, prev_hash, entry, hash, actor, target FROM audit WHERE seq=?1",
            [seq],
            |row| {
                let action: String = row.get(0)?;
                let bytes = (1..6).map(|i| row.get::<_, Vec<u8>>(i).map(|bytes| hex(&bytes)));
                Ok((action, bytes.collect::<Result<Vec<_>, _>>()?))
            },
        )
        .unwrap()
    };
    let first = "2506ee39a47cd251d94589481fde1862e0941530bc85ee4dd8e54e2073ccc8d8";
    let ids = [
        "000102030405060708090a0b0c0d0e0f",
        "101112131415161718191a1b1c1d1e1f",
    ];
    let expected = |action: &str, bytes: [&str; 3]| {
        let bytes = bytes.iter().chain(&ids).map(ToString::to_string);
        (action.to_owned(), bytes.collect::<Vec<_>>())
    };
    assert_eq!(
        row(1),
        expected(
            "accountSuspended",
            [
                &"00".repeat(32),
                "01000000006b2b4d800101000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f00",
                first,
            ]
        )
    );
    assert_eq!(
        row(2),
        expected(
            "quotaChanged",
            [
                first,
                "01000000006b2b4dbc0401000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f080000000140000000",
                "b0d407579079baa111b3412cbd5e982ae71af4bca9142997dd2f3dbec119a324",
            ]
        )
    );
    drop(conn);
    assert!(matches!(
        db.check_chain(),
        Ok(Chain::Whole(Head { seq: 2, .. }))
    ));
}

#[test]
fn a_reuse_is_told_once_and_without_an_actor() {
    let dir = Dir::new();
    let db = dir.with_devices();
    let empty = Head {
        seq: 0,
        hash: [0; 32],
    };
    assert_eq!(db.check_chain(), Ok(Chain::Whole(empty)));
    assert_eq!(revoke(&db, UNKNOWN), Revoked::NoSuchDevice);
    assert_eq!(entries(&db), 0);
    assert_eq!(revoke(&db, BENS), Revoked::Now);
    assert_eq!(revoke(&db, BENS), Revoked::Already);
    assert_eq!(entries(&db), 1);
    let row: (Option<Vec<u8>>, String, Vec<u8>, Vec<u8>) = lock(&db.reader)
        .query_row(
            "SELECT actor, action, target, entry FROM audit",
            [],
            |row| row.try_into(),
        )
        .unwrap();
    let entry = format!(
        "010000000000000007060000000000000000000000000000000000{}10{}",
        hex(&BEN.0),
        hex(&BENS.0)
    );
    assert_eq!((row.0, row.1.as_str()), (None, "reuseRevoked"));
    assert_eq!((row.2, hex(&row.3)), (BEN.0.to_vec(), entry));
}

#[test]
fn a_changed_missing_or_exchanged_row_is_found() {
    let dir = Dir::new();
    let db = with_entries(&dir);
    assert!(matches!(
        db.check_chain(),
        Ok(Chain::Whole(Head { seq: 7, .. }))
    ));
    drop(db);
    let whole = fs::read(dir.file()).unwrap();
    for (sql, bad) in [
        // The last byte of the entry, of the hash and of the previous hash of row 3.
        (
            "UPDATE audit SET entry=substr(entry,1,44)||x'02' WHERE seq=3",
            3,
        ),
        (
            "UPDATE audit SET hash=CAST(substr(hash,1,31)||x'00' AS BLOB) WHERE seq=3",
            3,
        ),
        ("UPDATE audit SET prev_hash=zeroblob(32) WHERE seq=3", 3),
        ("UPDATE audit SET hash=x'00' WHERE seq=7", 7),
        ("UPDATE audit SET hash='text' WHERE seq=7", 7),
        // The columns that repeat the entry.
        ("UPDATE audit SET target=actor WHERE seq=2", 2),
        ("UPDATE audit SET target=NULL WHERE seq=2", 2),
        ("UPDATE audit SET actor=target WHERE seq=2", 2),
        ("UPDATE audit SET actor=NULL WHERE seq=2", 2),
        ("UPDATE audit SET actor=zeroblob(16) WHERE seq=7", 7),
        ("UPDATE audit SET action='accountSuspended' WHERE seq=2", 2),
        ("DELETE FROM audit WHERE seq=1", 2),
        ("DELETE FROM audit WHERE seq=4", 5),
        (
            "UPDATE audit SET seq=100 WHERE seq=4; UPDATE audit SET seq=4 WHERE seq=5; \
             UPDATE audit SET seq=5 WHERE seq=100",
            4,
        ),
        ("UPDATE audit SET seq=-1 WHERE seq=1", -1),
        ("UPDATE audit SET seq=0 WHERE seq=1", 0),
    ] {
        let dir = Dir::new();
        fs::write(dir.file(), &whole).unwrap();
        let db = SystemDb::open(&dir.file()).unwrap();
        damage(&db, sql);
        assert_eq!(db.check_chain(), Ok(Chain::BrokenAt(bad)), "{sql}");
    }
}

/// An entry that no call writes, in a chain whose hashes are right.
#[test]
fn an_entry_of_another_form_is_found() {
    let by = |actor: [u8; 16], form: u8, number: u8, acted: u8, length: u8, detail: &[u8]| {
        [
            &[form],
            &[0; 8][..],
            &[number, acted],
            &actor,
            &ANNA.0,
            &[length],
            detail,
        ]
        .concat()
    };
    let entry = |form, number, acted, length, detail: &[u8]| {
        by([0; 16], form, number, acted, length, detail)
    };
    for (entry, action, good) in [
        // Without an actor its 16 bytes are zero.
        (by(BEN.0, 1, 1, 1, 0, &[]), "accountSuspended", true),
        (by(BEN.0, 1, 1, 0, 0, &[]), "accountSuspended", false),
        // The length is that of the detail, also where the detail alone would do.
        (entry(1, 3, 0, 0, &[3]), "roleChanged", false),
        (entry(1, 3, 0, 2, &[3]), "roleChanged", false),
        // SCR-072, change 5: number 6 has no actor.
        (entry(1, 6, 0, 16, &[1; 16]), "reuseRevoked", true),
        (by(BEN.0, 1, 6, 1, 16, &[1; 16]), "reuseRevoked", false),
        (entry(1, 1, 0, 0, &[]), "accountSuspended", true),
        (entry(2, 1, 0, 0, &[]), "accountSuspended", false),
        (entry(1, 1, 2, 0, &[]), "accountSuspended", false),
        (entry(1, 1, 0, 1, &[]), "accountSuspended", false),
        (entry(1, 1, 0, 1, &[1]), "accountSuspended", false),
        (entry(1, 3, 0, 1, &[3]), "roleChanged", true),
        (entry(1, 3, 0, 1, &[4]), "roleChanged", false),
        (entry(1, 3, 0, 1, &[0]), "roleChanged", false),
        (entry(1, 6, 0, 15, &[0; 15]), "reuseRevoked", false),
        (entry(1, 10, 0, 0, &[]), "other", false),
        (vec![], "accountSuspended", false),
    ] {
        let dir = Dir::new();
        let db = dir.with_devices();
        let start = [0; 32];
        let head = Head {
            seq: 0,
            hash: start,
        };
        let next = head.next(&entry).unwrap();
        // The columns agree with the entry, so only its form can be at fault.
        let actor = (entry.get(10) == Some(&1)).then(|| entry[11..27].to_vec());
        lock(&db.writer)
            .execute(
                "INSERT INTO audit VALUES(1, ?1, ?6, ?2, ?3, ?4, ?5)",
                (start, action, ANNA.0, &entry, next.hash, actor),
            )
            .unwrap();
        let expected = if good {
            Chain::Whole(next)
        } else {
            Chain::BrokenAt(1)
        };
        assert_eq!(db.check_chain(), Ok(expected), "{entry:?}");
    }
}

#[test]
fn inv_5_an_entry_longer_than_the_budget_is_not_read() {
    let entry = [&[1], &[0; 8][..], &[1, 0], &[0; 16], &ANNA.0, &[0]].concat();
    assert_eq!(entry.len(), 44);
    let mut budget = Budget::new(43);
    assert!(repeated(&entry, &mut budget).is_none());
    // A refused charge takes nothing, and one that fits is taken.
    assert!(budget.charge(43).is_some() && budget.charge(1).is_none());
    let mut budget = Budget::new(45);
    assert!(repeated(&entry, &mut budget).is_some());
    assert!(budget.charge(2).is_none() && budget.charge(1).is_some());
}

/// The limit of the chain, and no fault: whoever holds the file can write a whole one.
#[test]
fn a_chain_written_anew_or_cut_off_is_not_found() {
    let dir = Dir::new();
    let db = with_entries(&dir);
    damage(&db, "DELETE FROM audit WHERE seq=7");
    assert!(matches!(
        db.check_chain(),
        Ok(Chain::Whole(Head { seq: 6, .. }))
    ));
    damage(&db, "DELETE FROM audit");
    add(&db, 7, Some(BEN), ANNA, Action::AccountSuspended);
    assert!(matches!(
        db.check_chain(),
        Ok(Chain::Whole(Head { seq: 1, .. }))
    ));
}

#[test]
fn two_threads_that_append_make_one_chain_without_a_gap() {
    let dir = Dir::new();
    let db = dir.with_devices();
    let other = SystemDb::open(&dir.file()).unwrap();
    std::thread::scope(|scope| {
        for db in [&db, &db, &other] {
            scope.spawn(move || {
                for _ in 0..50 {
                    let mut writer = lock(&db.writer);
                    let transaction =
                        Transaction::new(&mut writer, TransactionBehavior::Immediate).unwrap();
                    append(&transaction, 7, None, ANNA, Action::AccountSuspended).unwrap();
                    transaction.commit().unwrap();
                }
            });
        }
    });
    assert!(matches!(
        db.check_chain(),
        Ok(Chain::Whole(Head { seq: 150, .. }))
    ));
}

/// Damage at the end of the chain after which no entry can follow.
pub const NO_END: [&str; 5] = [
    "UPDATE audit SET hash=x'00'",
    "UPDATE audit SET hash='text'",
    "UPDATE audit SET seq=0",
    "UPDATE audit SET seq=-1",
    "UPDATE audit SET seq=9223372036854775807",
];

/// Working reading, exception to SCR-072, owed an addendum.
#[test]
fn a_damaged_chain_does_not_keep_a_reused_device_alive() {
    for sql in NO_END {
        let dir = Dir::new();
        let db = dir.with_devices();
        assert_eq!(revoke(&db, BENS), Revoked::Now);
        damage(&db, sql);
        assert_eq!(revoke(&db, ANNAS), Revoked::Now, "{sql}");
        assert!(revoked(&db, ANNAS), "{sql}");
        assert_eq!(entries(&db), 1, "{sql}");
        assert!(matches!(db.check_chain(), Ok(Chain::BrokenAt(_))), "{sql}");
    }
}

/// The other half: every change but that one needs its entry.
#[test]
fn a_damaged_chain_stops_every_other_change() {
    for sql in NO_END {
        let dir = Dir::new();
        let db = dir.with_devices();
        assert_eq!(revoke(&db, BENS), Revoked::Now);
        damage(&db, sql);
        let before = rows(&db);
        let limit = QuotaLimit::new(9).unwrap();
        drop(intents::order(
            &db,
            ANNA,
            Order::QuotaLimit { limit, by: ANNA },
            &mut || {},
        ));
        let failed = db.run_intents(8, |_, _| Applied::Done);
        assert_eq!(failed, Err(SystemError::DamagedRow), "{sql}");
        assert_eq!(rows(&db), before, "{sql}");
        assert_eq!(entries(&db), 1, "{sql}");
        assert_eq!(intents::states(&db), ["pending"], "{sql}");
    }
}

/// A full disk is no damage: the revocation fails too, and can be repeated.
#[test]
fn a_reuse_whose_entry_cannot_be_written_for_another_reason_fails() {
    let dir = Dir::new();
    let db = dir.with_devices();
    lock(&db.writer)
        .execute_batch(
            "CREATE TRIGGER breaks BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT, 'no'); END",
        )
        .unwrap();
    let failed = db.revoke(ReusedDevice::new(ANNAS), 7);
    assert!(matches!(
        failed,
        Err(SystemError::Database(Error::Sqlite { .. }))
    ));
    assert!(!revoked(&db, ANNAS));
}

/// The entry needs the id of the account, and the device is revoked without it.
#[test]
fn a_device_of_a_damaged_account_id_is_revoked_without_an_entry() {
    let dir = Dir::new();
    let db = dir.with_devices();
    damage(
        &db,
        "UPDATE account SET uuid=x'b2' WHERE login='ben'; \
         UPDATE device_index SET account_uuid=x'b2' WHERE device_id=x'01010101010101010101010101010103'",
    );
    assert_eq!(revoke(&db, BENS), Revoked::Now);
    assert_eq!(revoke(&db, BENS), Revoked::Already);
    assert_eq!(entries(&db), 0);
    assert_eq!(db.damaged(), Ok(Damaged { ids: 2, intents: 0 }));
}

/// SCR-003, part a, decision 7: the two entries about a domain, byte for byte.
#[test]
fn the_entries_about_a_domain_have_their_bytes() {
    let dir = Dir::new();
    let db = dir.with_devices();
    let nobody = AccountId([0; 16]);
    let by = AccountId([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
    add(&db, 1_798_000_000, None, nobody, Action::DomainAdded(1));
    add(
        &db,
        1_798_000_060,
        Some(by),
        nobody,
        Action::DomainActivated(2),
    );
    add(&db, 1_798_000_120, Some(by), nobody, Action::DomainAdded(3));
    let stored: Vec<Vec<u8>> = lock(&db.writer)
        .prepare("SELECT entry FROM audit ORDER BY seq")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(
        hex(&stored[0]),
        "01000000006b2b4d800a000000000000000000000000000000000000000000000000000000000000000000080000000000000001"
    );
    assert_eq!(
        hex(&stored[1]),
        "01000000006b2b4dbc0b01000102030405060708090a0b0c0d0e0f00000000000000000000000000000000080000000000000002"
    );
    assert!(matches!(db.check_chain(), Ok(Chain::Whole(_))));

    let entry = |number: u8, target: u8, detail: &[u8]| {
        let length = u8::try_from(detail.len()).unwrap();
        [
            &[1],
            &[0; 8][..],
            &[number, 0],
            &[0; 16],
            &[target; 16],
            &[length],
            detail,
        ]
        .concat()
    };
    let one = 1_i64.to_be_bytes();
    for number in [10, 11] {
        assert!(audit::repeated(&entry(number, 0, &one), &mut Budget::new(299)).is_some());
        for bad in [
            entry(number, 1, &one),
            entry(number, 0, &one[1..]),
            entry(number, 0, &0_i64.to_be_bytes()),
            entry(number, 0, &(-1_i64).to_be_bytes()),
        ] {
            assert!(
                audit::repeated(&bad, &mut Budget::new(299)).is_none(),
                "{bad:?}"
            );
        }
    }

    // Owners and administrators see them; a member does not, also not one whose id is 16 zero bytes.
    let shown = |actor, device, about| {
        AdminScope::new(&db, actor, device)
            .log(None, 9, about)
            .unwrap()
            .list
    };
    let all = shown(ANNA, ANNAS, None);
    let told: Vec<_> = all
        .iter()
        .map(|entry| (entry.action, entry.account.is_none(), entry.domain))
        .collect();
    assert_eq!(
        told,
        [
            ("domainAdded", true, Some(3)),
            ("domainActivated", true, Some(2)),
            ("domainAdded", true, Some(1)),
        ]
    );
    assert!(shown(ANNA, ANNAS, Some(nobody)).is_empty());
    assert!(shown(BEN, BENS, None).is_empty());
    let device = DeviceId([8; 16]);
    run_sql(
        &db,
        "INSERT INTO account VALUES(zeroblob(16),'zero','member','active',1,1,NULL,1); \
         INSERT INTO device_index(device_id, account_uuid) VALUES(x'08080808080808080808080808080808', zeroblob(16))",
    );
    assert!(shown(nobody, device, None).is_empty());

    // A row whose column says one thing and whose entry another is not left out.
    run_sql(
        &db,
        "UPDATE audit SET action='accountSuspended' WHERE seq=1",
    );
    let failed = AdminScope::new(&db, nobody, device).log(None, 9, None);
    assert_eq!(failed.err(), Some(AdminError::DamagedEntry(1)));
}

fn run_sql(db: &SystemDb, sql: &str) {
    lock(&db.writer).execute_batch(sql).unwrap();
}
