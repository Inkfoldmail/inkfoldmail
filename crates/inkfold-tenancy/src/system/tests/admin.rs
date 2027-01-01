//! What administration may do (SCR-073, change 2). The tables of who may do what are written out here from the
//! request, and are to be the same as `ADMIN_TABLE` of `inkfold-admin-api`, which this crate cannot see.

use std::cell::{Cell, RefCell};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::process::Command;

use super::super::admin::*;
use super::intents::states;
use super::*;

mod offboard;

const CARA: AccountId = AccountId([0xc3; 16]);
const DORA: AccountId = AccountId([0xd4; 16]);
const EDDA: AccountId = AccountId([0xe5; 16]);
const NOBODY: AccountId = AccountId([0x99; 16]);
const CARAS: DeviceId = DeviceId([4; 16]);
const DORAS: DeviceId = DeviceId([5; 16]);

const STATES: [AccountState; 5] = [
    AccountState::Invited,
    AccountState::Active,
    AccountState::Suspended,
    AccountState::Offboarding,
    AccountState::Deleted,
];

/// Two owners, Anna and Dora; two administrators, Cara and Edda; and Ben, a member.
fn people(dir: &Dir) -> SystemDb {
    let db = dir.with_devices();
    let conn = lock(&db.writer);
    for (AccountId(id), login, role) in [
        (CARA, "canary-cara", "admin"),
        (DORA, "canary-dora", "owner"),
        (EDDA, "canary-edda", "admin"),
    ] {
        conn.execute(
            "INSERT INTO account VALUES(?1, ?2, ?3, 'active', 1, 1, NULL, 1)",
            (id, login, role),
        )
        .unwrap();
    }
    for (DeviceId(device), AccountId(account)) in [(CARAS, CARA), (DORAS, DORA)] {
        conn.execute(
            "INSERT INTO device_index(device_id, account_uuid) VALUES(?1, ?2)",
            [device, account],
        )
        .unwrap();
    }
    drop(conn);
    db
}

fn limit(bytes: i64) -> QuotaLimit {
    QuotaLimit::new(bytes).unwrap()
}

/// The bytes of the database and of its log. The `-shm` is left out: each reader changes it.
fn bytes(dir: &Dir) -> Vec<(PathBuf, Vec<u8>)> {
    let mut files = contents(dir);
    files.retain(|(path, _)| !path.to_str().unwrap().ends_with("-shm"));
    files
}

fn unchanged(dir: &Dir, before: &[(PathBuf, Vec<u8>)]) {
    assert!(bytes(dir) == before, "a file changed");
}

fn put(db: &SystemDb, AccountId(id): AccountId, column: &str, value: impl rusqlite::ToSql) {
    let sql = format!("UPDATE account SET {column}=?2 WHERE uuid=?1");
    let changed = lock(&db.writer)
        .execute(&sql, rusqlite::params![id, value])
        .unwrap();
    assert_eq!(changed, 1);
}

fn text(state: AccountState) -> &'static str {
    match state {
        AccountState::Invited => "invited",
        AccountState::Active => "active",
        AccountState::Suspended => "suspended",
        AccountState::Offboarding => "offboarding",
        AccountState::Deleted => "deleted",
    }
}

/// Role, state, limit and time of the last change, as they are stored.
fn stored(db: &SystemDb, AccountId(id): AccountId) -> (String, String, i64, i64) {
    lock(&db.writer)
        .query_row(
            "SELECT role, state, quota_bytes, updated FROM account WHERE uuid=?1",
            [id],
            |row| row.try_into(),
        )
        .unwrap()
}

/// Actor, action, target and detail of an entry.
type Told = (Option<Vec<u8>>, String, Vec<u8>, Vec<u8>);

/// Each entry, the oldest first.
fn log(db: &SystemDb) -> Vec<Told> {
    assert!(matches!(db.check_chain(), Ok(Chain::Whole(_))));
    lock(&db.writer)
        .prepare("SELECT actor, action, target, substr(entry,45) FROM audit ORDER BY seq")
        .unwrap()
        .query_map([], |row| row.try_into())
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn told(
    AccountId(by): AccountId,
    action: &str,
    AccountId(target): AccountId,
    detail: &[u8],
) -> Told {
    (Some(by.into()), action.into(), target.into(), detail.into())
}

const NOTHING: Change = Change {
    account: BEN,
    role: None,
    state: None,
};

/// One change, with what became of it.
fn set(scope: &AdminScope<'_>, change: Change) -> Result<Result<(), Refusal>, AdminError> {
    let mut found = None;
    scope.set_accounts(&[change], 8, |outcomes| {
        assert_eq!(outcomes.len(), 1);
        found = Some(outcomes[0]);
        true
    })?;
    Ok(found.unwrap())
}

/// Those who may make no change at all, whatever the target: a member; a suspended owner; nobody; an owner with an
/// unknown device, with another's, and with a revoked one.
const OUTSIDE: [(AccountId, DeviceId); 6] = [
    (BEN, BENS),
    (DORA, DORAS),
    (NOBODY, UNKNOWN),
    (ANNA, UNKNOWN),
    (ANNA, CARAS),
    (ANNA, ANNAS_OTHER),
];

type Outcome = Result<(), Refusal>;
const NO: Outcome = Err(Refusal::Forbidden);
const GONE: Outcome = Err(Refusal::NotFound);

/// An account, its role, and what comes of a call on it while its state is no hindrance.
type Target = (AccountId, &'static str, Outcome);

/// SCR-073, change 2: whom an owner and an administrator reach with `Account/set`. The targets are the caller, a
/// member, another administrator, another owner, and nobody.
const REACH: [(AccountId, DeviceId, [Target; 5]); 2] = [
    (
        ANNA,
        ANNAS,
        [
            (ANNA, "owner", NO),
            (BEN, "member", Ok(())),
            (CARA, "admin", Ok(())),
            (DORA, "owner", Ok(())),
            (NOBODY, "", GONE),
        ],
    ),
    (
        CARA,
        CARAS,
        [
            (CARA, "admin", NO),
            (BEN, "member", Ok(())),
            (EDDA, "admin", NO),
            (DORA, "owner", NO),
            (NOBODY, "", GONE),
        ],
    ),
];

/// One of the calls of the matrix: who calls, and what the target is before it.
struct Case<'a> {
    dir: &'a Dir,
    db: &'a SystemDb,
    actor: AccountId,
    device: DeviceId,
    target: AccountId,
    role: &'static str,
    state: AccountState,
    reached: Outcome,
}

impl Case<'_> {
    /// Whether the state lets administration change the account.
    fn open(&self) -> bool {
        matches!(self.state, AccountState::Active | AccountState::Suspended)
    }

    /// Makes the call on the target as the case says. A refused one changes no byte and is not told.
    fn check(&self, expected: Outcome, call: impl FnOnce(&AdminScope<'_>) -> Outcome) {
        lock(&self.db.writer)
            .execute_batch("DELETE FROM intent; DELETE FROM audit")
            .unwrap();
        if self.target != NOBODY {
            put(self.db, self.target, "role", self.role);
            put(self.db, self.target, "state", text(self.state));
            put(self.db, self.target, "quota_bytes", 1);
        }
        let before = bytes(self.dir);
        let found = call(&AdminScope::new(self.db, self.actor, self.device));
        let at = format!("{} {:?}", self.role, self.state);
        assert_eq!(found, expected, "{at}");
        if expected.is_err() {
            unchanged(self.dir, &before);
            assert_eq!(audit::entries(self.db), 0, "{at}");
        }
    }
}

/// Each actor of [`REACH`] with each target in each state.
fn each_case(check: impl Fn(&Case<'_>)) {
    let dir = Dir::new();
    let db = people(&dir);
    for (actor, device, targets) in REACH {
        for (target, role, reached) in targets {
            for state in STATES {
                // The caller is active, and nobody has no state.
                let fixed = target == actor || target == NOBODY;
                if fixed && state != AccountState::Active {
                    continue;
                }
                check(&Case {
                    dir: &dir,
                    db: &db,
                    actor,
                    device,
                    target,
                    role,
                    state,
                    reached,
                });
            }
        }
    }
}

#[test]
fn inv_11_who_may_set_whose_state_and_role() {
    each_case(|case| {
        let change = Change {
            account: case.target,
            ..NOTHING
        };
        for wanted in STATES {
            let settable = matches!(wanted, AccountState::Active | AccountState::Suspended);
            let refused = Err(Refusal::State);
            let allowed = if case.open() && settable {
                Ok(())
            } else {
                refused
            };
            let expected = case.reached.and(allowed);
            let state = Some(wanted);
            case.check(expected, |scope| {
                set(scope, Change { state, ..change }).unwrap()
            });
            if expected.is_ok() {
                assert_eq!(stored(case.db, case.target).1, text(wanted));
                let told = i64::from(case.state != wanted);
                assert_eq!(audit::entries(case.db), told);
            }
        }
        for (wanted, name) in [
            (Role::Owner, "owner"),
            (Role::Admin, "admin"),
            (Role::Member, "member"),
        ] {
            // Only an owner grants more than `member`.
            let granted = if case.actor == ANNA || wanted == Role::Member {
                Ok(())
            } else {
                NO
            };
            let refused = Err(Refusal::Role);
            let allowed = if case.open() { Ok(()) } else { refused };
            let expected = case.reached.and(granted).and(allowed);
            let role = Some(wanted);
            case.check(expected, |scope| {
                set(scope, Change { role, ..change }).unwrap()
            });
            if expected.is_ok() {
                assert_eq!(stored(case.db, case.target).0, name);
                let told = i64::from(case.role != name);
                assert_eq!(audit::entries(case.db), told);
            }
        }
    });
}

/// The same reach, with one exception: an owner may change the own limit.
#[test]
fn inv_11_who_may_order_whose_limit() {
    each_case(|case| {
        let reached = if case.target == ANNA {
            Ok(())
        } else {
            case.reached
        };
        let refused = Err(Refusal::Limit);
        let expected = reached.and(if case.open() { Ok(()) } else { refused });
        case.check(expected, |scope| {
            let ordered = scope.order_limit(case.target, limit(7), 8, |_, _| Applied::Done);
            ordered
                .unwrap()
                .map(|applied| assert_eq!(applied, Applied::Done))
        });
        assert_eq!(states(case.db).len(), usize::from(expected.is_ok()));
        if expected.is_ok() {
            assert_eq!(stored(case.db, case.target).2, 7);
            assert_eq!(audit::entries(case.db), 1);
        }
    });
}

#[test]
fn inv_4_who_may_call_nothing_changes_nothing() {
    let dir = Dir::new();
    let db = people(&dir);
    revoke(&db, ANNAS_OTHER);
    put(&db, DORA, "state", "suspended");
    let before = bytes(&dir);
    for (at, (actor, device)) in OUTSIDE.into_iter().enumerate() {
        let scope = AdminScope::new(&db, actor, device);
        for account in [actor, BEN, CARA, ANNA, NOBODY] {
            let change = Change {
                account,
                role: Some(Role::Admin),
                state: Some(AccountState::Suspended),
            };
            let refused = Err(AdminError::Forbidden);
            assert_eq!(
                scope.set_accounts(&[change], 8, |_| unreachable!()),
                refused,
                "{at}"
            );
            // Also without anything to do.
            assert_eq!(scope.set_accounts(&[], 8, |_| unreachable!()), refused);
            let ordered = scope.order_limit(account, limit(7), 8, |_, _| unreachable!());
            assert_eq!(ordered, Err(AdminError::Forbidden), "{at}");
        }
    }
    unchanged(&dir, &before);
}

/// `Account/get`, `Account/query`, `AuditLog/query` and `Domain/get` of the table: a member sees the own account.
#[test]
fn inv_11_who_may_read_what() {
    let dir = Dir::new();
    let db = people(&dir);
    lock(&db.writer)
        .execute_batch(
            "INSERT INTO domain VALUES(2,'b.example','disabled','secret'),(1,'a.example','active',''),\
             (3,'c.example','pending','')",
        )
        .unwrap();
    revoke(&db, ANNAS_OTHER);
    let everybody = [ANNA, BEN, CARA, DORA, EDDA];
    for (actor, device, seen) in [
        (ANNA, ANNAS, &everybody[..]),
        (CARA, CARAS, &everybody),
        (BEN, BENS, &[BEN]),
    ] {
        let scope = AdminScope::new(&db, actor, device);
        for target in everybody.into_iter().chain([NOBODY]) {
            for state in STATES {
                // Who asks is active.
                if target != NOBODY && target != actor {
                    put(&db, target, "state", text(state));
                }
                let found = scope.accounts(&[target]).unwrap();
                let expected = usize::from(seen.contains(&target));
                assert_eq!(found.len(), expected);
                assert!(found.iter().all(|account| account.id == target));
            }
            if target != NOBODY {
                put(&db, target, "state", "active");
            }
        }
        // In the order that was asked for.
        let mut asked = everybody;
        asked.reverse();
        let found: Vec<_> = scope.accounts(&asked).unwrap();
        let mut expected = seen.to_vec();
        expected.reverse();
        assert!(found.iter().map(|account| account.id).eq(expected));
        let page = scope.page(0, 256).unwrap();
        assert!(page.ids == seen && page.total == u32::try_from(seen.len()).unwrap());
        let domains = scope.domains().unwrap();
        let expected = [
            (1, "a.example", DomainState::Active),
            (2, "b.example", DomainState::Disabled),
            (3, "c.example", DomainState::Pending),
        ];
        assert!(
            domains
                .iter()
                .map(|d| (d.id, &*d.name, d.state))
                .eq(expected)
        );
    }
    put(&db, DORA, "state", "suspended");
    for (actor, device) in OUTSIDE.into_iter().skip(1) {
        let scope = AdminScope::new(&db, actor, device);
        assert_eq!(scope.accounts(&[actor]).err(), Some(AdminError::Forbidden));
        assert_eq!(scope.page(0, 1).err(), Some(AdminError::Forbidden));
        assert_eq!(scope.domains().err(), Some(AdminError::Forbidden));
        let log = scope.log(None, 1, Some(actor)).err();
        assert_eq!(log, Some(AdminError::Forbidden));
    }
}

#[test]
fn an_account_is_shown_with_its_newest_pending_limit() {
    let dir = Dir::new();
    let db = people(&dir);
    put(&db, BEN, "quota_bytes", 5);
    put(&db, BEN, "updated", 6);
    let scope = AdminScope::new(&db, ANNA, ANNAS);
    let ben = || scope.accounts(&[BEN]).unwrap().remove(0);
    let mut expected = Account {
        id: BEN,
        login: "ben".into(),
        role: Role::Member,
        state: AccountState::Active,
        quota: limit(5),
        quota_pending: None,
        updated: 6,
    };
    assert!(ben() == expected);
    for bytes in [9, 7] {
        let later = scope.order_limit(BEN, limit(bytes), 8, |_, _| Applied::Later);
        assert_eq!(later, Ok(Ok(Applied::Later)));
        expected.quota_pending = Some(limit(bytes));
        assert!(ben() == expected);
    }
    // Nobody else's, no other kind, and none that has ended.
    lock(&db.writer)
        .execute(
            "INSERT INTO intent(kind, account_uuid, payload, state) VALUES('aliasKill', ?1, zeroblob(32), 'pending')",
            [CARA.0],
        )
        .unwrap();
    assert!(scope.accounts(&[CARA]).unwrap()[0].quota_pending.is_none());
    db.run_intents(9, |_, _| Applied::Done).unwrap();
    (expected.quota, expected.quota_pending, expected.updated) = (limit(7), None, 9);
    assert!(ben() == expected);
}

#[test]
fn the_ids_come_in_pages() {
    let dir = Dir::new();
    let db = people(&dir);
    damage(
        &db,
        "INSERT INTO account VALUES(x'00','short','member','active',1,1,NULL,1), \
         ('0123456789abcdef','text','member','active',1,1,NULL,1)",
    );
    let scope = AdminScope::new(&db, ANNA, ANNAS);
    for (position, limit, expected) in [
        (0, 2, &[ANNA, BEN][..]),
        (2, 2, &[CARA, DORA]),
        (4, 2, &[EDDA]),
        (5, 2, &[]),
        (u32::MAX, 2, &[]),
        // At least one.
        (1, 0, &[BEN]),
    ] {
        let page = scope.page(position, limit).unwrap();
        assert!(page.ids == expected && page.total == 5, "{position}");
    }
    for i in 0..300_u16 {
        let mut id = [0xff; 16];
        id[..2].copy_from_slice(&i.to_be_bytes());
        lock(&db.writer)
            .execute(
                "INSERT INTO account VALUES(?1, ?2, 'member', 'active', 1, 1, NULL, 1)",
                (id, i),
            )
            .unwrap();
    }
    let page = scope.page(0, u32::MAX).unwrap();
    assert_eq!((page.ids.len(), page.total), (256, 305));
}

#[test]
fn a_call_changes_each_account_whole_and_tells_of_it() {
    let dir = Dir::new();
    let db = people(&dir);
    put(&db, EDDA, "state", "suspended");
    let change = |account, role, state| Change {
        account,
        role,
        state,
    };
    let suspended = Some(AccountState::Suspended);
    let changes = [
        change(BEN, Some(Role::Admin), suspended),
        change(NOBODY, None, suspended),
        // The role alone could be changed.
        change(CARA, Some(Role::Member), Some(AccountState::Deleted)),
        change(ANNA, Some(Role::Member), None),
        change(EDDA, Some(Role::Owner), Some(AccountState::Active)),
        change(DORA, Some(Role::Member), None),
    ];
    let mut outcomes = Vec::new();
    AdminScope::new(&db, ANNA, ANNAS)
        .set_accounts(&changes, 1_798_000_000, |found| {
            // Before the commit.
            assert_eq!(db.device(BENS).unwrap().unwrap().role, Role::Member);
            outcomes = found.to_vec();
            true
        })
        .unwrap();
    let expected = [
        Ok(()),
        Err(Refusal::NotFound),
        Err(Refusal::State),
        Err(Refusal::Forbidden),
        Ok(()),
        Ok(()),
    ];
    assert_eq!(outcomes, expected);
    for (account, role, state, updated) in [
        (ANNA, "owner", "active", 1),
        (BEN, "admin", "suspended", 1_798_000_000),
        (CARA, "admin", "active", 1),
        (DORA, "member", "active", 1_798_000_000),
        (EDDA, "owner", "active", 1_798_000_000),
    ] {
        let expected = (role.to_owned(), state.to_owned(), 1, updated);
        assert_eq!(stored(&db, account), expected);
    }
    let expected = [
        told(ANNA, "accountSuspended", BEN, &[]),
        told(ANNA, "roleChanged", BEN, &[2]),
        told(ANNA, "accountReactivated", EDDA, &[]),
        told(ANNA, "roleChanged", EDDA, &[3]),
        told(ANNA, "roleChanged", DORA, &[1]),
    ];
    assert_eq!(log(&db), expected);
}

#[test]
fn what_changes_nothing_is_not_told_and_writes_nothing() {
    let dir = Dir::new();
    let db = people(&dir);
    let scope = AdminScope::new(&db, ANNA, ANNAS);
    let before = bytes(&dir);
    for change in [
        NOTHING,
        Change {
            role: Some(Role::Member),
            state: Some(AccountState::Active),
            ..NOTHING
        },
    ] {
        assert_eq!(set(&scope, change), Ok(Ok(())));
    }
    let same = scope.order_limit(BEN, limit(1), 8, |_, _| unreachable!());
    assert_eq!(same, Ok(Ok(Applied::Done)));
    unchanged(&dir, &before);

    // With another limit on its way, the one in force is an order like any other.
    for (bytes, answer) in [(9, Applied::Later), (1, Applied::Later)] {
        let ordered = scope.order_limit(BEN, limit(bytes), 8, |_, _| answer);
        assert_eq!(ordered, Ok(Ok(answer)));
    }
    db.run_intents(9, |_, _| Applied::Done).unwrap();
    assert_eq!(stored(&db, BEN).2, 1);
    assert_eq!(states(&db), ["applied", "applied"]);
}

/// The limit that waits already is ordered no second time; another one is, also if the first was asked for before.
#[test]
fn a_limit_that_waits_is_not_ordered_again() {
    let dir = Dir::new();
    let db = people(&dir);
    let scope = AdminScope::new(&db, ANNA, ANNAS);
    let order = |bytes| scope.order_limit(BEN, limit(bytes), 8, |_, _| Applied::Later);
    assert_eq!(order(7), Ok(Ok(Applied::Later)));
    let before = bytes(&dir);
    for _ in 0..2 {
        let again = scope.order_limit(BEN, limit(7), 9, |_, _| unreachable!());
        assert_eq!(again, Ok(Ok(Applied::Later)));
    }
    unchanged(&dir, &before);
    // The same limit for another account is an order of its own.
    let other = scope.order_limit(CARA, limit(7), 8, |_, _| Applied::Later);
    assert_eq!(other, Ok(Ok(Applied::Later)));
    assert_eq!(states(&db), ["pending", "pending"]);
    db.run_intents(9, |_, _| Applied::Done).unwrap();
    assert_eq!(states(&db), ["applied", "applied"]);
    let entry = |target| told(ANNA, "quotaChanged", target, &7_i64.to_be_bytes());
    assert_eq!(log(&db), [entry(BEN), entry(CARA)]);

    // Of 9 and then 5, only the newest is the one that waits.
    for bytes in [9, 5, 9] {
        assert_eq!(order(bytes), Ok(Ok(Applied::Later)));
    }
    db.run_intents(9, |_, _| Applied::Done).unwrap();
    assert_eq!((stored(&db, BEN).2, states(&db).len()), (9, 5));
}

/// SCR-073, change 3: *not found*, *forbidden*, the state, the role.
#[test]
fn the_first_refusal_in_the_order_of_the_request_is_given() {
    let dir = Dir::new();
    let db = people(&dir);
    put(&db, BEN, "state", "invited");
    put(&db, EDDA, "state", "invited");
    let deleted = Some(AccountState::Deleted);
    let change = |account, role, state| Change {
        account,
        role: Some(role),
        state,
    };
    for (change, expected) in [
        (change(NOBODY, Role::Owner, deleted), Refusal::NotFound),
        (change(EDDA, Role::Member, deleted), Refusal::Forbidden),
        (change(BEN, Role::Admin, deleted), Refusal::Forbidden),
        (change(BEN, Role::Member, deleted), Refusal::State),
        (change(BEN, Role::Member, None), Refusal::Role),
    ] {
        let found = set(&AdminScope::new(&db, CARA, CARAS), change);
        assert_eq!(found, Ok(Err(expected)));
    }
}

#[test]
fn an_answer_that_fails_changes_nothing() {
    let dir = Dir::new();
    let db = people(&dir);
    let scope = AdminScope::new(&db, ANNA, ANNAS);
    let change = Change {
        role: Some(Role::Admin),
        state: Some(AccountState::Suspended),
        ..NOTHING
    };
    let (rows_before, before) = (rows(&db), bytes(&dir));
    let failed = scope.set_accounts(&[change], 8, |outcomes| {
        assert_eq!(outcomes, [Ok(())]);
        false
    });
    assert_eq!(failed, Err(AdminError::NoAnswer));
    let panicked = catch_unwind(AssertUnwindSafe(|| {
        scope.set_accounts(&[change], 8, |_| panic!("the answer"))
    }));
    assert!(panicked.is_err());
    unchanged(&dir, &before);
    assert_eq!(rows(&db), rows_before);
    assert_eq!(audit::entries(&db), 0);
    assert_eq!(set(&scope, change), Ok(Ok(())));
}

/// Two owners take the role from each other at the same moment. Over one value, where the lock of the writer orders
/// them, and over two, where `SQLite` does.
#[test]
fn an_owner_is_always_left() {
    let dir = Dir::new();
    let db = people(&dir);
    let other = SystemDb::open(&dir.file()).unwrap();
    for round in 0..1000 {
        put(&db, ANNA, "role", "owner");
        put(&db, DORA, "role", "owner");
        let start = Barrier::new(2);
        // A former owner calls nothing, and one who is an administrator now reaches no owner.
        let (role, refused) = [
            (Role::Member, Err(AdminError::Forbidden)),
            (Role::Admin, Ok(Err(Refusal::Forbidden))),
        ][round / 2 % 2];
        let run = |db, actor, device, account| {
            let scope = AdminScope::new(db, actor, device);
            start.wait();
            let change = Change {
                account,
                role: Some(role),
                state: None,
            };
            set(&scope, change)
        };
        let second = [&db, &other][round % 2];
        let answers = std::thread::scope(|scope| {
            let first = scope.spawn(|| run(&db, ANNA, ANNAS, DORA));
            let second = run(second, DORA, DORAS, ANNA);
            [first.join().unwrap(), second]
        });
        let (anna, dora) = (stored(&db, ANNA).0, stored(&db, DORA).0);
        let expected = if anna == "owner" {
            assert_ne!(dora, "owner", "round {round}");
            [Ok(Ok(())), refused]
        } else {
            assert_eq!(dora, "owner", "round {round}");
            [refused, Ok(Ok(()))]
        };
        assert_eq!(answers, expected, "round {round}");
    }
    assert_eq!(audit::entries(&db), 1000);
    assert!(matches!(db.check_chain(), Ok(Chain::Whole(_))));
}

/// INV-4. The door has seen the device and the role; then they change.
#[test]
fn what_changed_since_the_door_is_seen() {
    for how in ["device", "state", "role"] {
        let dir = Dir::new();
        let db = people(&dir);
        let scope = AdminScope::new(&db, CARA, CARAS);
        assert_eq!(scope.accounts(&[BEN]).unwrap().len(), 1);
        match how {
            "device" => assert_eq!(revoke(&db, CARAS), Revoked::Now),
            "state" => put(&db, CARA, "state", "suspended"),
            _ => put(&db, CARA, "role", "member"),
        }
        let before = bytes(&dir);
        let change = Change {
            state: Some(AccountState::Suspended),
            ..NOTHING
        };
        assert_eq!(set(&scope, change), Err(AdminError::Forbidden), "{how}");
        let ordered = scope.order_limit(BEN, limit(7), 8, |_, _| unreachable!());
        assert_eq!(ordered, Err(AdminError::Forbidden), "{how}");
        unchanged(&dir, &before);
    }
}

#[test]
fn a_limit_is_tried_once_and_what_became_of_it_is_told() {
    let dir = Dir::new();
    let db = people(&dir);
    let scope = AdminScope::new(&db, CARA, CARAS);
    let asked = Cell::new(0);
    let order = |bytes, answer| {
        scope.order_limit(BEN, limit(bytes), 8, |account, what| {
            // The order is on disk, and no lock is held.
            assert_eq!(states(&db).last().unwrap(), "pending");
            assert!(db.reader.try_lock().is_ok());
            let by = CARA;
            let limit = limit(bytes);
            assert!(account == BEN && *what == Order::QuotaLimit { limit, by });
            asked.set(asked.get() + 1);
            answer
        })
    };
    assert_eq!(order(7, Applied::Refused), Ok(Ok(Applied::Refused)));
    assert_eq!(stored(&db, BEN), ("member".into(), "active".into(), 1, 1));
    assert_eq!(audit::entries(&db), 0);
    assert_eq!(order(7, Applied::Done), Ok(Ok(Applied::Done)));
    assert_eq!(stored(&db, BEN), ("member".into(), "active".into(), 7, 8));
    let expected = [told(CARA, "quotaChanged", BEN, &7_i64.to_be_bytes())];
    assert_eq!(log(&db), expected);
    assert_eq!(order(9, Applied::Later), Ok(Ok(Applied::Later)));
    assert_eq!(asked.get(), 3);
    // Behind the one that waits, the store is not asked.
    assert_eq!(order(5, Applied::Done), Ok(Ok(Applied::Later)));
    assert_eq!(asked.get(), 3);
    assert_eq!(states(&db), ["failed", "applied", "pending", "pending"]);
    assert_eq!((stored(&db, BEN).2, audit::entries(&db)), (7, 1));
    // The holds have ended.
    db.run_intents(9, |_, _| Applied::Done).unwrap();
    assert_eq!(stored(&db, BEN).2, 5);
}

/// No change without its entry. The limit is not even asked for in the store, which could not be undone there.
#[test]
fn a_damaged_chain_stops_an_administrator() {
    for sql in audit::NO_END {
        let dir = Dir::new();
        let db = people(&dir);
        revoke(&db, BENS);
        damage(&db, sql);
        let scope = AdminScope::new(&db, ANNA, ANNAS);
        let before = bytes(&dir);
        let failed = scope.set_accounts(
            &[Change {
                role: Some(Role::Admin),
                ..NOTHING
            }],
            8,
            |_| unreachable!(),
        );
        let damaged = AdminError::System(SystemError::DamagedRow);
        assert_eq!(failed, Err(damaged), "{sql}");
        let ordered = scope.order_limit(BEN, limit(7), 8, |_, _| unreachable!());
        assert_eq!(ordered, Err(damaged), "{sql}");
        unchanged(&dir, &before);
    }
}

/// Neither as the caller nor as the target, and no error shows what is stored.
#[test]
fn inv_7_a_damaged_row_is_not_acted_on_and_no_error_shows_it() {
    for (who, column, value) in [
        (ANNA, "role", "'canary'"),
        (ANNA, "state", "'canary'"),
        (BEN, "role", "'canary'"),
        (BEN, "state", "'canary'"),
        (BEN, "quota_bytes", "'canary'"),
        (BEN, "quota_bytes", "-1"),
        (BEN, "quota_bytes", "9007199254740992"),
        (BEN, "login", "CAST('canary' AS BLOB)"),
        (BEN, "login", "CAST(x'63616e617279ff' AS TEXT)"),
        (BEN, "login", "printf('canary%294d', 1)"),
        (BEN, "updated", "'canary'"),
    ] {
        let dir = Dir::new();
        let db = people(&dir);
        let uuid = if who == ANNA { "a1" } else { "b2" }.repeat(16);
        damage(
            &db,
            &format!("UPDATE account SET {column}={value} WHERE uuid=x'{uuid}'"),
        );
        let scope = AdminScope::new(&db, ANNA, ANNAS);
        let before = bytes(&dir);
        let change = Change {
            state: Some(AccountState::Suspended),
            ..NOTHING
        };
        for error in [
            scope.accounts(&[BEN]).err(),
            set(&scope, change).err(),
            scope
                .order_limit(BEN, limit(7), 8, |_, _| unreachable!())
                .err(),
        ] {
            let error = error.unwrap();
            let damaged = AdminError::System(SystemError::DamagedRow);
            assert_eq!(error, damaged, "{column}={value}");
            let shown = format!("{error} {error:?}");
            assert!(!shown.contains("canary"), "{shown}");
        }
        unchanged(&dir, &before);
    }
    for error in [
        AdminError::Forbidden,
        AdminError::NoAnswer,
        AdminError::DamagedEntry(3),
    ] {
        assert_ne!(error.to_string(), "");
    }
    // A device whose account is not there is damage too, and nobody's.
    let dir = Dir::new();
    let db = people(&dir);
    damage(&db, "DELETE FROM account WHERE login='anna'");
    let scope = AdminScope::new(&db, ANNA, ANNAS);
    let damaged = Some(AdminError::System(SystemError::DamagedRow));
    assert_eq!(scope.domains().err(), damaged);
}

/// The longest text that is read is 299 bytes.
#[test]
fn inv_5_a_name_that_is_too_long_or_no_text_is_damage() {
    let damaged = Some(AdminError::System(SystemError::DamagedRow));
    for (value, good) in [
        ("printf('%299d', 1)", true),
        ("printf('%300d', 1)", false),
        ("printf('%5000000d', 1)", false),
        ("CAST('b.example' AS BLOB)", false),
        ("CAST(x'62ff' AS TEXT)", false),
    ] {
        let dir = Dir::new();
        let db = people(&dir);
        damage(
            &db,
            &format!(
                "INSERT INTO domain VALUES(1,{value},'active',''); \
                 UPDATE account SET login={value} WHERE login='ben'"
            ),
        );
        let scope = AdminScope::new(&db, ANNA, ANNAS);
        let expected = if good { None } else { damaged };
        assert_eq!(scope.domains().err(), expected, "{value}");
        assert_eq!(scope.accounts(&[BEN]).err(), expected, "{value}");
    }
}

/// Six entries: 1 to 4 about Ben, Cara, Ben and Ben, 5 a reuse of Ben's device, 6 one of Anna's.
fn with_log(dir: &Dir) -> SystemDb {
    let db = people(dir);
    let scope = AdminScope::new(&db, ANNA, ANNAS);
    let change = |account, role, state| {
        let change = Change {
            account,
            role,
            state,
        };
        assert_eq!(set(&scope, change), Ok(Ok(())));
    };
    change(BEN, None, Some(AccountState::Suspended));
    change(CARA, Some(Role::Owner), None);
    change(BEN, None, Some(AccountState::Active));
    let done = scope.order_limit(BEN, limit(7), 9, |_, _| Applied::Done);
    assert_eq!(done, Ok(Ok(Applied::Done)));
    assert_eq!(revoke(&db, BENS), Revoked::Now);
    assert_eq!(revoke(&db, ANNAS_OTHER), Revoked::Now);
    lock(&db.writer)
        .execute("UPDATE device_index SET revoked=0", [])
        .unwrap();
    db
}

fn numbers(log: &Log) -> Vec<i64> {
    log.list.iter().map(|entry| entry.seq).collect()
}

#[test]
fn inv_11_a_reuse_is_shown_only_to_the_account_it_is_about() {
    let dir = Dir::new();
    let db = with_log(&dir);
    for (actor, device, about, expected) in [
        (ANNA, ANNAS, None, &[6, 4, 3, 2, 1][..]),
        (ANNA, ANNAS, Some(ANNA), &[6]),
        (ANNA, ANNAS, Some(BEN), &[4, 3, 1]),
        (ANNA, ANNAS, Some(NOBODY), &[]),
        (DORA, DORAS, None, &[4, 3, 2, 1]),
        // Cara is an owner by now.
        (CARA, CARAS, Some(ANNA), &[]),
        (BEN, BENS, None, &[5, 4, 3, 1]),
        (BEN, BENS, Some(BEN), &[5, 4, 3, 1]),
        (BEN, BENS, Some(CARA), &[]),
    ] {
        let log = AdminScope::new(&db, actor, device)
            .log(None, 256, about)
            .unwrap();
        assert_eq!(numbers(&log), expected);
        assert!(!log.has_more);
    }
    put(&db, CARA, "role", "admin");
    let log = AdminScope::new(&db, CARA, CARAS).log(None, 256, None);
    assert_eq!(numbers(&log.unwrap()), [4, 3, 2, 1]);
}

#[test]
fn the_log_comes_in_pages_with_what_each_entry_tells() {
    let dir = Dir::new();
    let db = with_log(&dir);
    let scope = AdminScope::new(&db, BEN, BENS);
    for (before, limit, expected, more) in [
        (None, 2, &[5, 4][..], true),
        (Some(4), 2, &[3, 1], false),
        (Some(4), 1, &[3], true),
        (Some(4), 0, &[3], true),
        (Some(1), 2, &[], false),
        (Some(i64::MIN), 2, &[], false),
        (None, u32::MAX, &[5, 4, 3, 1], false),
    ] {
        let log = scope.log(before, limit, None).unwrap();
        assert_eq!((&*numbers(&log), log.has_more), (expected, more));
    }
    let entry = |seq, at, actor, action, account| Entry {
        seq,
        at,
        actor,
        action,
        account: Some(account),
        domain: None,
        role: None,
        quota: None,
    };
    let owner = Entry {
        role: Some(Role::Owner),
        ..entry(2, 8, Some(ANNA), "roleChanged", CARA)
    };
    let seven = Entry {
        quota: Some(limit(7)),
        ..entry(4, 9, Some(ANNA), "quotaChanged", BEN)
    };
    let own = scope.log(None, 256, None).unwrap().list;
    let expected = [
        entry(5, 7, None, "reuseRevoked", BEN),
        seven,
        entry(3, 8, Some(ANNA), "accountReactivated", BEN),
        entry(1, 8, Some(ANNA), "accountSuspended", BEN),
    ];
    assert!(own == expected);
    let all = AdminScope::new(&db, ANNA, ANNAS).log(None, 256, None);
    assert!(all.unwrap().list[3] == owner);

    // The other two roles.
    for role in [Some(Role::Member), Some(Role::Admin)] {
        let scope = AdminScope::new(&db, ANNA, ANNAS);
        let change = Change {
            account: CARA,
            role,
            state: None,
        };
        assert_eq!(set(&scope, change), Ok(Ok(())));
        assert_eq!(scope.log(None, 1, None).unwrap().list[0].role, role);
    }

    // No more than 256 at once.
    lock(&db.writer).execute_batch("DELETE FROM audit").unwrap();
    let scope = AdminScope::new(&db, ANNA, ANNAS);
    for at in 0..257 {
        let state = [AccountState::Suspended, AccountState::Active][at % 2];
        let state = Some(state);
        assert_eq!(set(&scope, Change { state, ..NOTHING }), Ok(Ok(())));
    }
    let log = scope.log(None, u32::MAX, None).unwrap();
    assert_eq!((log.list.len(), log.has_more), (256, true));
    let log = scope.log(Some(257), 256, None).unwrap();
    assert_eq!((log.list.len(), log.has_more), (256, false));
}

/// The log of [`with_log`], damaged.
fn with_damaged_log(dir: &Dir, sql: &str) -> SystemDb {
    let db = with_log(dir);
    damage(&db, sql);
    db
}

#[test]
fn a_row_of_the_log_that_is_not_its_entry_is_damage() {
    for (sql, seq) in [
        (
            "UPDATE audit SET action='accountReactivated' WHERE seq=1",
            1,
        ),
        ("UPDATE audit SET actor=NULL WHERE seq=1", 1),
        ("UPDATE audit SET entry=x'01' WHERE seq=1", 1),
        ("UPDATE audit SET entry='text' WHERE seq=1", 1),
        ("UPDATE audit SET target=x'b2' WHERE seq=1", 1),
        // A reuse of Ben's that is passed off as something else.
        ("UPDATE audit SET action='accountSuspended' WHERE seq=5", 5),
        // A limit above 2^53 - 1.
        (
            "UPDATE audit SET entry=CAST(substr(entry,1,44)||x'7fffffffffffffff' AS BLOB) WHERE seq=4",
            4,
        ),
    ] {
        let dir = Dir::new();
        let db = with_damaged_log(&dir, sql);
        let failed = AdminScope::new(&db, ANNA, ANNAS).log(None, 256, None);
        assert_eq!(failed.err(), Some(AdminError::DamagedEntry(seq)), "{sql}");
    }
}

/// Whoever would see the row by its columns or by its entry is told, and nobody else. A row left out would look like
/// the reuse of another account.
#[test]
fn a_row_with_a_changed_column_is_not_left_out() {
    // The owner's log, the owner's about Ben, about Cara and about herself, Ben's own, and Dora's.
    for (sql, seq, told) in [
        // Entry 1 is Ben's suspension.
        (
            "UPDATE audit SET action='reuseRevoked' WHERE seq=1",
            1,
            [true, true, false, false, true, true],
        ),
        (
            "UPDATE audit SET target=(SELECT uuid FROM account WHERE login='canary-cara') WHERE seq=1",
            1,
            [true, true, true, false, true, true],
        ),
        // Entry 5 is a reuse of Ben's: moved to Anna, it is in her log by the column and in his by the entry.
        (
            "UPDATE audit SET target=(SELECT uuid FROM account WHERE login='anna') WHERE seq=5",
            5,
            [true, false, false, true, true, false],
        ),
    ] {
        let dir = Dir::new();
        let db = with_damaged_log(&dir, sql);
        for (at, (actor, device, about)) in [
            (ANNA, ANNAS, None),
            (ANNA, ANNAS, Some(BEN)),
            (ANNA, ANNAS, Some(CARA)),
            (ANNA, ANNAS, Some(ANNA)),
            (BEN, BENS, None),
            (DORA, DORAS, None),
        ]
        .into_iter()
        .enumerate()
        {
            let failed = AdminScope::new(&db, actor, device).log(None, 256, about);
            let expected = told[at].then_some(AdminError::DamagedEntry(seq));
            assert_eq!(failed.err(), expected, "{sql}, log {at}");
        }
    }
}

/// The error tells the number of the damaged entry, and a page below it can be read.
#[test]
fn the_log_goes_on_below_a_damaged_entry() {
    let dir = Dir::new();
    let db = with_damaged_log(&dir, "UPDATE audit SET actor=NULL WHERE seq=3");
    let scope = AdminScope::new(&db, ANNA, ANNAS);
    let above = scope.log(None, 2, None).unwrap();
    assert_eq!((&*numbers(&above), above.has_more), (&[6, 4][..], true));
    let Some(AdminError::DamagedEntry(seq)) = scope.log(Some(4), 2, None).err() else {
        panic!("a damaged entry");
    };
    assert_eq!(seq, 3);
    let below = scope.log(Some(seq), 2, None).unwrap();
    assert_eq!((&*numbers(&below), below.has_more), (&[2, 1][..], false));
}

/// Which call a child makes and at which step it stops, as `<step>:<call>:<directory>`.
const CHILD: &str = "SYSTEM_ADMIN_CRASH";

const BOTH: [Change; 2] = [
    Change {
        account: BEN,
        role: Some(Role::Admin),
        state: Some(AccountState::Suspended),
    },
    Change {
        account: CARA,
        role: Some(Role::Member),
        state: None,
    },
];

/// The store of the crash test is a file.
fn apply_in_file(dir: &Path, what: &Order) -> Applied {
    let Order::QuotaLimit { limit, .. } = what else {
        unreachable!()
    };
    fs::write(dir.join("limit"), limit.get().to_string()).unwrap();
    Applied::Done
}

fn child(value: &str) {
    let mut parts = value.splitn(3, ':');
    let mut next = || parts.next().unwrap();
    let mut left: usize = next().parse().unwrap();
    let (call, dir) = (next(), PathBuf::from(next()));
    let mut step = || {
        if left == 0 {
            std::process::abort();
        }
        left -= 1;
    };
    let db = SystemDb::open(&dir.join("system.db")).unwrap();
    let scope = AdminScope::new(&db, ANNA, ANNAS);
    if call == "set" {
        scope
            .set_accounts_in_steps(&BOTH, 8, |_| true, &mut step)
            .unwrap();
    } else {
        for bytes in [7, 9] {
            let mut apply = |_, what: &Order| apply_in_file(&dir, what);
            let done = scope.order_limit_in_steps(BEN, limit(bytes), 8, &mut apply, &mut step);
            assert_eq!(done, Ok(Ok(Applied::Done)));
        }
    }
}

/// Stops a process after every step. A call that sets is there whole with its entries, or not at all. A limit that was
/// ordered ends, after a replay, as if nothing had happened. A stopped process is not a power cut.
#[test]
fn a_crash_at_any_step_leaves_a_whole_call_or_none() {
    if let Ok(value) = std::env::var(CHILD) {
        return child(&value);
    }
    // To set: the caller is checked, each account is done, the answer is written, the commit.
    // Of one limit: 2 to write it, 1 after the store, 5 to end it.
    for (call, steps, committed) in [("set", 5, 5), ("limit", 16, 0)] {
        for step in 0..=steps {
            let at = format!("{call}, step {step}");
            let dir = Dir::new();
            drop(people(&dir));
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "system::tests::admin::a_crash_at_any_step_leaves_a_whole_call_or_none",
                    "--exact",
                ])
                .env(CHILD, format!("{step}:{call}:{}", dir.0.to_str().unwrap()))
                .output()
                .unwrap();
            // The last child comes to its end, so no step is left out.
            let signal = (step < steps).then_some(6);
            assert_eq!(output.status.signal(), signal, "{at}: {output:?}");
            assert_eq!(output.status.success(), step == steps, "{at}");

            let db = SystemDb::open(&dir.file()).unwrap();
            if call == "set" {
                // The step after the commit is the last one.
                let done = step + 1 >= committed;
                let (ben, cara) = (stored(&db, BEN), stored(&db, CARA));
                let expected = if done {
                    [("admin", "suspended", 8), ("member", "active", 8)]
                } else {
                    [("member", "active", 1), ("admin", "active", 1)]
                };
                let found = [&ben, &cara].map(|row| (&*row.0, &*row.1, row.3));
                assert_eq!(found, expected, "{at}");
                assert_eq!(log(&db).len(), [0, 3][usize::from(done)], "{at}");
                continue;
            }
            let applied = |db: &SystemDb| {
                let states = states(db);
                states.iter().filter(|state| *state == "applied").count()
            };
            let limits = [1, 7, 9];
            // Never a change without its mark and its entry, also before the replay.
            let done = applied(&db);
            assert_eq!(stored(&db, BEN).2, limits[done], "{at}");
            assert_eq!(log(&db).len(), done, "{at}");
            let calls = RefCell::new(0);
            for _ in 0..2 {
                db.run_intents(8, |_, what| {
                    *calls.borrow_mut() += 1;
                    apply_in_file(&dir.0, what)
                })
                .unwrap();
                let written = states(&db).len();
                assert_eq!(applied(&db), written, "{at}");
                assert_eq!(*calls.borrow(), written - done, "{at}");
                assert_eq!(stored(&db, BEN).2, limits[written], "{at}");
                let kept = fs::read_to_string(dir.0.join("limit")).ok();
                let expected = (written > 0).then(|| limits[written].to_string());
                assert_eq!(kept, expected, "{at}");
                let entry = |bytes: i64| told(ANNA, "quotaChanged", BEN, &bytes.to_be_bytes());
                assert_eq!(log(&db), [entry(7), entry(9)][..written], "{at}");
            }
        }
    }
}

/// Not a check: prints what the calls cost with 250 accounts, 5,000 ended orders and 5,000 entries.
/// `cargo test -p inkfold-tenancy --release -- --ignored --nocapture the_cost_of_administration`
#[test]
#[ignore = "a measurement"]
fn the_cost_of_administration() {
    fn time<T>(what: &str, call: impl FnOnce() -> T) -> T {
        let start = std::time::Instant::now();
        let found = call();
        println!("{what}: {:?}", start.elapsed());
        found
    }
    let dir = Dir::new();
    let db = people(&dir);
    for n in 0..245_u128 {
        lock(&db.writer)
            .execute(
                "INSERT INTO account VALUES(?1, ?2, 'member', 'active', 1, 1, NULL, 1)",
                (n.to_be_bytes(), n.to_string()),
            )
            .unwrap();
    }
    let scope = AdminScope::new(&db, ANNA, ANNAS);
    time("5000 limits", || {
        for n in 0..5000 {
            let account = AccountId((n % 245_u128).to_be_bytes());
            let bytes = limit(i64::try_from(n).unwrap() + 2);
            let done = scope.order_limit(account, bytes, 8, |_, _| Applied::Done);
            assert_eq!(done, Ok(Ok(Applied::Done)));
        }
    });
    let ids = time("page of 250", || scope.page(0, 256)).unwrap().ids;
    let found = time("250 accounts", || scope.accounts(&ids)).unwrap();
    assert_eq!(found.len(), 250);
    time("domains", || scope.domains()).unwrap();
    let log = time("log of 256", || scope.log(None, 256, None)).unwrap();
    assert_eq!(log.list.len(), 256);
    let log = time("log about one account", || {
        scope.log(None, 256, Some(ids[0]))
    })
    .unwrap();
    assert_eq!(log.list.len(), 21);
    let suspend = ids.iter().map(|id| Change {
        account: *id,
        role: None,
        state: Some(AccountState::Suspended),
    });
    let changes: Vec<_> = suspend.collect();
    time("250 suspensions in one call", || {
        scope.set_accounts(&changes, 8, |_| true)
    })
    .unwrap();
    drop(db);
    println!("file: {} bytes", fs::metadata(dir.file()).unwrap().len());
}

/// The install of [`emptied`] with these people: the key, `example.org` as domain 1, and three entries.
fn with_a_domain(dir: &Dir) -> SystemDb {
    drop(emptied(dir));
    let db = SystemDb::open(&dir.file()).unwrap();
    add_people(&db);
    let conn = lock(&db.writer);
    conn.execute_batch(
        "INSERT INTO account VALUES(x'c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3','canary-cara','admin','active',1,1,NULL,1); \
         INSERT INTO account VALUES(x'd4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4','canary-dora','owner','suspended',1,1,NULL,1); \
         INSERT INTO device_index(device_id, account_uuid) VALUES(x'04040404040404040404040404040404', x'c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3'); \
         INSERT INTO device_index(device_id, account_uuid) VALUES(x'05050505050505050505050505050505', x'd4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4');",
    )
    .unwrap();
    drop(conn);
    db
}

type Made = Vec<Result<i64, DomainRefusal>>;
type Changed = Vec<Result<(), DomainRefusal>>;

fn domains(
    scope: &AdminScope<'_>,
    create: &[&str],
    update: &[(i64, DomainState)],
) -> Result<(Made, Changed), AdminError> {
    let mut found = (Vec::new(), Vec::new());
    scope.set_domains(&names(create), update, 8, |made, changed| {
        found = (made.to_vec(), changed.to_vec());
        true
    })?;
    Ok(found)
}

/// Every row of `domain` and `audit`.
fn domain_rows(db: &SystemDb) -> Vec<Vec<Value>> {
    let mut found = table(&lock(&db.writer), "domain");
    found.extend(table(&lock(&db.writer), "audit"));
    found
}

#[test]
fn inv_11_only_an_owner_sets_domains() {
    let dir = Dir::new();
    let db = with_a_domain(&dir);
    let before = domain_rows(&db);
    for (actor, device) in [(CARA, CARAS), (BEN, BENS)] {
        let scope = AdminScope::new(&db, actor, device);
        let refused = domains(&scope, &["example.net"], &[(1, DomainState::Active)]);
        assert_eq!(refused, Err(AdminError::Forbidden));
    }
    assert_eq!(domain_rows(&db), before);
}

#[test]
fn inv_4_an_owner_who_may_no_longer_call_sets_no_domain() {
    let dir = Dir::new();
    let db = with_a_domain(&dir);
    lock(&db.writer)
        .execute_batch(
            "UPDATE device_index SET revoked=1 WHERE device_id=x'02020202020202020202020202020202'",
        )
        .unwrap();
    let before = domain_rows(&db);
    for (actor, device) in [
        (DORA, DORAS),
        (ANNA, ANNAS_OTHER),
        (ANNA, UNKNOWN),
        (ANNA, BENS),
    ] {
        let scope = AdminScope::new(&db, actor, device);
        let refused = domains(&scope, &["example.net"], &[(1, DomainState::Active)]);
        assert_eq!(refused, Err(AdminError::Forbidden));
    }
    assert_eq!(domain_rows(&db), before);
}

/// SCR-003, part a, test 4.
#[test]
fn domains_are_made_and_set_active_with_their_entries() {
    let dir = Dir::new();
    let db = with_a_domain(&dir);
    let scope = AdminScope::new(&db, ANNA, ANNAS);
    lock(&db.writer)
        .execute_batch("INSERT INTO domain VALUES(2,'off.example.org','disabled','')")
        .unwrap();
    let active = DomainState::Active;
    let before = domain_rows(&db);
    // `answer` fails: nothing is changed.
    let failed = scope.set_domains(&names(&["example.net"]), &[(1, active)], 8, |_, _| false);
    assert_eq!(failed, Err(AdminError::NoAnswer));
    assert_eq!(domain_rows(&db), before);

    let found = domains(
        &scope,
        &["example.org", "Example.net", "example", "example.net"],
        &[
            (9, active),
            (2, active),
            (1, DomainState::Pending),
            (1, DomainState::Disabled),
            (1, active),
            (1, active),
        ],
    );
    let taken = Err(DomainRefusal::Name);
    let state = Err(DomainRefusal::State);
    let expected = (
        vec![taken, taken, taken, Ok(3)],
        vec![
            Err(DomainRefusal::NotFound),
            state,
            state,
            state,
            Ok(()),
            Ok(()),
        ],
    );
    assert_eq!(found, Ok(expected));
    let shown = scope.domains().unwrap();
    let shown: Vec<_> = shown
        .iter()
        .map(|domain| (domain.id, domain.name.as_str(), domain.state))
        .collect();
    assert_eq!(
        shown,
        [
            (1, "example.org", active),
            (2, "off.example.org", DomainState::Disabled),
            (3, "example.net", DomainState::Pending),
        ]
    );
    let selectors: String = lock(&db.writer)
        .query_row("SELECT dkim_selectors FROM domain WHERE id=3", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(selectors, "");
    // Each entry once, and by the caller.
    let told: Vec<_> = scope.log(None, 3, None).unwrap().list;
    let told: Vec<_> = told
        .iter()
        .map(|entry| (entry.action, entry.actor == Some(ANNA), entry.domain))
        .collect();
    assert_eq!(
        told[..2],
        [
            ("domainActivated", true, Some(1)),
            ("domainAdded", true, Some(3)),
        ]
    );
    assert_eq!(told[2].0, "inviteWithdrawn");
    assert!(matches!(db.check_chain(), Ok(Chain::Whole(_))));
}

#[test]
fn a_twenty_first_domain_is_too_many() {
    let dir = Dir::new();
    let db = with_a_domain(&dir);
    lock(&db.writer)
        .execute_batch("INSERT INTO domain VALUES(2,'off.example.org','disabled','')")
        .unwrap();
    let scope = AdminScope::new(&db, ANNA, ANNAS);
    let more: Vec<String> = (3..=21).map(|n| format!("d{n}.example.org")).collect();
    let more: Vec<&str> = more.iter().map(String::as_str).collect();
    let (made, _) = domains(&scope, &more, &[]).unwrap();
    assert_eq!(made[..18], (3..=20).map(Ok).collect::<Vec<_>>());
    assert_eq!(made[18..], [Err(DomainRefusal::TooMany)]);
    // The limit comes before the name.
    let (made, _) = domains(&scope, &["example.org"], &[]).unwrap();
    assert_eq!(made, [Err(DomainRefusal::TooMany)]);
}

#[test]
fn of_two_owners_who_add_the_twentieth_domain_one_wins() {
    let dir = Dir::new();
    let db = with_a_domain(&dir);
    let other = SystemDb::open(&dir.file()).unwrap();
    let conn = lock(&db.writer);
    for n in 2..=19 {
        conn.execute(
            "INSERT INTO domain VALUES(?1, ?2, 'pending', '')",
            (n, format!("d{n}.example.org")),
        )
        .unwrap();
    }
    drop(conn);
    for round in 0..1000 {
        lock(&db.writer)
            .execute_batch("DELETE FROM domain WHERE id>19")
            .unwrap();
        let start = Barrier::new(2);
        let add = |db, name: &str| {
            start.wait();
            let scope = AdminScope::new(db, ANNA, ANNAS);
            domains(&scope, &[name], &[]).unwrap().0[0].is_ok()
        };
        let second = [&db, &other][round % 2];
        let won = std::thread::scope(|scope| {
            let first = scope.spawn(|| add(&db, "a.example.net"));
            let second = add(second, "b.example.net");
            [first.join().unwrap(), second]
        });
        assert_eq!(won.iter().filter(|won| **won).count(), 1, "round {round}");
    }
}

#[test]
fn without_the_key_no_domain_is_set() {
    let dir = Dir::new();
    let db = with_a_domain(&dir);
    lock(&db.writer)
        .execute_batch("DELETE FROM directory")
        .unwrap();
    let before = domain_rows(&db);
    let owner = AdminScope::new(&db, ANNA, ANNAS);
    let no_key = Err(AdminError::System(SystemError::NoDirectory));
    for (create, update) in [
        (&["example.net"][..], &[][..]),
        (&[], &[(1, DomainState::Active)]),
    ] {
        assert_eq!(domains(&owner, create, update), no_key);
    }
    let cara = AdminScope::new(&db, CARA, CARAS);
    assert_eq!(
        domains(&cara, &["example.net"], &[]),
        Err(AdminError::Forbidden)
    );
    assert_eq!(domain_rows(&db), before);
}

/// Stops a process after every step of a `set_domains`: it is there whole or not at all. A stopped process is not a
/// power cut.
#[test]
fn a_crash_at_any_step_leaves_all_domains_or_none() {
    const SETTER: &str = "SYSTEM_DOMAINS_CRASH";
    let call = |db: &SystemDb, step: &mut dyn FnMut()| {
        let update = [(1, DomainState::Active)];
        let create = names(&["example.net"]);
        AdminScope::new(db, ANNA, ANNAS)
            .set_domains_in_steps(&create, &update, 8, |_, _| true, step)
            .unwrap();
    };
    if let Ok(value) = std::env::var(SETTER) {
        let (step, dir) = value.split_once(':').unwrap();
        let mut left: usize = step.parse().unwrap();
        let db = SystemDb::open(&PathBuf::from(dir).join("system.db")).unwrap();
        call(&db, &mut || {
            if left == 0 {
                std::process::abort();
            }
            left -= 1;
        });
        return;
    }
    // Begin, one made, one changed, before the commit, after it.
    for step in 0..=5 {
        let dir = Dir::new();
        let db = with_a_domain(&dir);
        let old = domain_rows(&db);
        drop(db);
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "system::tests::admin::a_crash_at_any_step_leaves_all_domains_or_none",
                "--exact",
            ])
            .env(SETTER, format!("{step}:{}", dir.0.to_str().unwrap()))
            .output()
            .unwrap();
        assert_eq!(child.status.success(), step == 5, "step {step}: {child:?}");
        let db = SystemDb::open(&dir.file()).unwrap();
        let found = domain_rows(&db);
        // Two rows of `domain` and two more entries.
        let expected = if step >= 4 { old.len() + 3 } else { old.len() };
        assert_eq!(found.len(), expected, "step {step}");
        assert!(matches!(db.check_chain(), Ok(Chain::Whole(_))));
    }
}
