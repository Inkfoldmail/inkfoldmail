//! The intents and their replay (SCR-072, change 2). A file or a map stands in for the store.

use std::cell::{Cell, RefCell};
use std::panic::{AssertUnwindSafe, catch_unwind};

use super::super::budget::Budget;
use super::super::intent::Held;
use super::*;

const ALIAS: [u8; 32] = [0xcc; 32];

/// Orders in a transaction of its own, with a step before the commit and one after it.
pub fn order<'a>(
    db: &'a SystemDb,
    account: AccountId,
    order: Order,
    step: &mut dyn FnMut(),
) -> Held<'a> {
    let mut writer = lock(&db.writer);
    let transaction = Transaction::new(&mut writer, TransactionBehavior::Immediate).unwrap();
    let held = db.write_intent(&transaction, account, order).unwrap();
    step();
    transaction.commit().unwrap();
    step();
    held
}

/// The state of each intent, by id.
pub fn states(db: &SystemDb) -> Vec<String> {
    lock(&db.writer)
        .prepare("SELECT state FROM intent ORDER BY id")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn limit(bytes: i64) -> Order {
    Order::QuotaLimit {
        limit: QuotaLimit::new(bytes).unwrap(),
        by: BEN,
    }
}

/// Leaves the intent to the replay.
fn leave(db: &SystemDb, account: AccountId, what: Order) {
    drop(order(db, account, what, &mut || {}));
}

fn quota(db: &SystemDb, AccountId(id): AccountId) -> (i64, i64) {
    lock(&db.writer)
        .query_row(
            "SELECT quota_bytes, updated FROM account WHERE uuid=?1",
            [id],
            |row| row.try_into(),
        )
        .unwrap()
}

/// Anna's alias.
fn with_alias(db: &SystemDb) {
    let conn = lock(&db.writer);
    conn.execute_batch("INSERT INTO domain VALUES(1,'example.org','active','')")
        .unwrap();
    conn.execute(
        "INSERT INTO address VALUES(?1, 1, ?2, 'alias', 'active', NULL)",
        (ALIAS, ANNA.0),
    )
    .unwrap();
}

fn alias_state(db: &SystemDb) -> String {
    lock(&db.writer)
        .query_row("SELECT state FROM address", [], |row| row.get(0))
        .unwrap()
}

/// `SQLite` gives the rows of a query without an order backwards, so an order that is left out is seen.
fn reverse_what_has_no_order(db: &SystemDb) {
    lock(&db.reader)
        .execute_batch("PRAGMA reverse_unordered_selects=ON")
        .unwrap();
}

/// The bytes of the request's worked example.
#[test]
fn an_order_is_stored_as_the_request_says() {
    let dir = Dir::new();
    let db = dir.with_devices();
    let by = AccountId(std::array::from_fn(|i| u8::try_from(i).unwrap()));
    let limit = QuotaLimit::new(5_368_709_120).unwrap();
    leave(&db, by, Order::QuotaLimit { limit, by });
    leave(&db, ANNA, Order::AliasKill(ALIAS));
    let rows: Vec<(String, Vec<u8>, String, String)> = lock(&db.writer)
        .prepare("SELECT kind, account_uuid, lower(hex(payload)), state FROM intent ORDER BY id")
        .unwrap()
        .query_map([], |row| row.try_into())
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let payload = "0000000140000000000102030405060708090a0b0c0d0e0f";
    let row = |kind: &str, account: AccountId, payload: &str| {
        let account = account.0.to_vec();
        (kind.into(), account, payload.into(), "pending".into())
    };
    let kill = row("aliasKill", ANNA, &"cc".repeat(32));
    assert_eq!(rows, [row("quotaLimit", by, payload), kill]);
}

/// A type holds the limit, so no other one reaches the table.
#[test]
fn a_limit_outside_its_range_cannot_be_ordered() {
    for bytes in [-1, i64::MIN, 1 << 53, i64::MAX] {
        assert_eq!(QuotaLimit::new(bytes), None, "{bytes}");
    }
    for bytes in [0, (1 << 53) - 1] {
        assert_eq!(QuotaLimit::new(bytes).unwrap().get(), bytes);
    }
}

#[test]
fn a_done_limit_changes_the_account_the_intent_and_the_log_together() {
    let dir = Dir::new();
    let db = dir.with_devices();
    let before = quota(&db, BEN);
    let held = order(&db, ANNA, limit(7), &mut || {});
    let mut asked = 0;
    let answer = held.run(
        8,
        &mut |account, what| {
            assert!(account == ANNA && *what == limit(7));
            asked += 1;
            Applied::Done
        },
        &mut || {},
    );
    assert_eq!((answer, asked), (Ok(Applied::Done), 1));
    assert_eq!((quota(&db, ANNA), quota(&db, BEN)), ((7, 8), before));
    assert_eq!(states(&db), ["applied"]);
    let entry: (Vec<u8>, String, Vec<u8>) = lock(&db.reader)
        .query_row("SELECT actor, action, target FROM audit", [], |row| {
            row.try_into()
        })
        .unwrap();
    let expected = (BEN.0.to_vec(), "quotaChanged".into(), ANNA.0.to_vec());
    assert_eq!(entry, expected);
    db.run_intents(9, |_, _| unreachable!("an ended intent"))
        .unwrap();
}

/// Each pair of answers for two limits of one account.
#[test]
fn of_two_limits_the_newer_one_that_was_done_wins() {
    use Applied::{Done, Refused};
    for (answers, expected, ended) in [
        ([Done, Done], 9, ["applied", "applied"]),
        ([Refused, Done], 9, ["failed", "applied"]),
        ([Done, Refused], 7, ["applied", "failed"]),
        ([Refused, Refused], 1, ["failed", "failed"]),
    ] {
        let dir = Dir::new();
        let db = dir.with_devices();
        reverse_what_has_no_order(&db);
        leave(&db, ANNA, limit(7));
        leave(&db, ANNA, limit(9));
        let mut store = 1;
        let mut answers = answers.into_iter();
        db.run_intents(8, |_, what| {
            let answer = answers.next().unwrap();
            if let (Done, Order::QuotaLimit { limit, .. }) = (answer, what) {
                store = limit.get();
            }
            answer
        })
        .unwrap();
        assert_eq!((quota(&db, ANNA).0, store), (expected, expected));
        assert_eq!(states(&db), ended);
        let applied = ended.iter().filter(|state| **state == "applied").count();
        assert_eq!(audit::entries(&db), i64::try_from(applied).unwrap());
    }
}

#[test]
fn a_kill_ends_only_an_alias_of_its_own_account() {
    for (account, kind, expected) in [
        (ANNA, "alias", "killed"),
        (BEN, "alias", "active"),
        (ANNA, "primary", "active"),
        (ANNA, "catchall", "active"),
    ] {
        let dir = Dir::new();
        let db = dir.with_devices();
        with_alias(&db);
        lock(&db.writer)
            .execute("UPDATE address SET kind=?1", [kind])
            .unwrap();
        leave(&db, account, Order::AliasKill(ALIAS));
        db.run_intents(8, |_, _| Applied::Done).unwrap();
        assert_eq!(alias_state(&db), expected, "{kind}");
        assert_eq!(states(&db), ["applied"]);
        // What a member does alone is not in the log.
        assert_eq!(audit::entries(&db), 0);
    }
}

#[test]
fn a_later_holds_up_its_own_account_only() {
    let dir = Dir::new();
    let db = dir.with_devices();
    for (account, bytes) in [(ANNA, 7), (BEN, 8), (ANNA, 9), (BEN, 10)] {
        leave(&db, account, limit(bytes));
    }
    let mut asked = 0;
    db.run_intents(8, |account, _| {
        asked += 1;
        [Applied::Done, Applied::Later][usize::from(account == ANNA)]
    })
    .unwrap();
    assert_eq!(asked, 3);
    assert_eq!(states(&db), ["pending", "applied", "pending", "applied"]);
    assert_eq!((quota(&db, ANNA).0, quota(&db, BEN).0), (1, 10));
    db.run_intents(9, |_, _| Applied::Done).unwrap();
    assert_eq!(quota(&db, ANNA), (9, 9));
}

#[test]
fn an_order_of_a_deleted_or_unknown_account_fails_and_nobody_is_asked() {
    let dir = Dir::new();
    let db = dir.with_devices();
    lock(&db.writer)
        .execute("UPDATE account SET state='deleted' WHERE login='anna'", [])
        .unwrap();
    leave(&db, ANNA, limit(7));
    leave(&db, AccountId([0xd4; 16]), limit(7));
    db.run_intents(8, |_, _| unreachable!()).unwrap();
    assert_eq!(states(&db), ["failed", "failed"]);

    // Deleted while the store was at work.
    leave(&db, BEN, limit(7));
    db.run_intents(8, |_, _| {
        lock(&db.writer)
            .execute("UPDATE account SET state='deleted'", [])
            .unwrap();
        Applied::Done
    })
    .unwrap();
    assert_eq!(states(&db), ["failed"; 3]);
    assert_eq!((quota(&db, BEN).0, audit::entries(&db)), (1, 0));
}

#[test]
fn a_damaged_intent_is_counted_never_applied_and_stops_its_account() {
    let limit_payload = |bytes: i64| [&bytes.to_be_bytes()[..], &BEN.0].concat();
    let blob = |length| Value::Blob(vec![0; length]);
    let anna = || Value::Blob(ANNA.0.into());
    for (kind, account, payload, stops) in [
        ("quotaLimit", anna(), blob(23), true),
        ("quotaLimit", anna(), blob(25), true),
        ("quotaLimit", anna(), blob(7), true),
        ("quotaLimit", anna(), limit_payload(-1).into(), true),
        ("quotaLimit", anna(), limit_payload(1 << 53).into(), true),
        ("quotaLimit", anna(), Value::Text("0".repeat(24)), true),
        ("aliasKill", anna(), blob(31), true),
        ("aliasKill", anna(), blob(33), true),
        ("other", anna(), blob(32), true),
        ("aliaskill", anna(), blob(32), true),
        // Of nobody: the row waits, and nobody else does.
        ("aliasKill", blob(15), blob(32), false),
        ("aliasKill", Value::Text("a".repeat(16)), blob(32), false),
    ] {
        let dir = Dir::new();
        let db = dir.with_devices();
        lock(&db.writer)
            .execute(
                "INSERT INTO intent(kind, account_uuid, payload, state) VALUES(?1, ?2, ?3, 'pending')",
                (kind, account, payload),
            )
            .unwrap();
        leave(&db, ANNA, limit(7));
        leave(&db, BEN, limit(8));
        db.run_intents(8, |_, _| Applied::Done).unwrap();
        let annas = if stops { "pending" } else { "applied" };
        assert_eq!(states(&db), ["pending", annas, "applied"], "{kind}");
        assert_eq!(db.damaged(), Ok(Damaged { ids: 0, intents: 1 }), "{kind}");
    }
}

/// Damage is damage in every state, not only while the row waits.
#[test]
fn a_damaged_intent_is_counted_also_when_it_has_ended() {
    let dir = Dir::new();
    let db = dir.with_devices();
    for (count, state) in (1..).zip(["pending", "applied", "failed"]) {
        lock(&db.writer)
            .execute(
                "INSERT INTO intent(kind, account_uuid, payload, state) VALUES('other', ?1, x'', ?2)",
                (ANNA.0, state),
            )
            .unwrap();
        let expected = Damaged {
            ids: 0,
            intents: count,
        };
        assert_eq!(db.damaged(), Ok(expected), "{state}");
    }
}

#[test]
fn inv_5_a_payload_longer_than_the_budget_is_not_read() {
    let kill = |budget: &mut Budget| {
        let kind = ValueRef::Text(b"aliasKill");
        Order::decode(kind, ValueRef::Blob(&ALIAS), budget)
    };
    let mut budget = Budget::new(31);
    assert!(kill(&mut budget).is_none());
    assert!(budget.charge(31).is_some());
    let mut budget = Budget::new(33);
    assert!(kill(&mut budget) == Some(Order::AliasKill(ALIAS)));
    assert!(budget.charge(2).is_none() && budget.charge(1).is_some());
}

/// The last guard for what the holds cannot see: a second connection, or a change from outside.
#[test]
fn an_intent_that_is_not_pending_any_more_cannot_be_ended_again() {
    for (change, state) in [
        ("state='applied'", "applied"),
        ("state='failed'", "failed"),
        // Still pending, and another order by now.
        ("kind='aliasKill'", "pending"),
    ] {
        for answer in [Applied::Done, Applied::Refused] {
            let dir = Dir::new();
            let db = dir.with_devices();
            let held = order(&db, ANNA, limit(7), &mut || {});
            lock(&db.writer)
                .execute(&format!("UPDATE intent SET {change}"), [])
                .unwrap();
            let before = rows(&db);
            let ended = held.end(8, answer, &mut || {});
            assert_eq!(ended, Err(SystemError::DamagedRow), "{change}");
            assert_eq!(states(&db), [state]);
            assert_eq!(rows(&db), before);
            assert_eq!(audit::entries(&db), 0);
        }
    }
}

/// An insert that is rolled back gives its id to the next one.
#[test]
fn a_hold_kept_over_a_rolled_back_order_ends_no_other_order() {
    for (account, next) in [
        (BEN, limit(7)),
        (ANNA, limit(9)),
        (ANNA, Order::AliasKill(ALIAS)),
    ] {
        let dir = Dir::new();
        let db = dir.with_devices();
        with_alias(&db);
        let kept = {
            let mut writer = lock(&db.writer);
            let transaction = writer.transaction().unwrap();
            // Kept without a commit, against what `write_intent` says.
            db.write_intent(&transaction, ANNA, limit(7)).unwrap()
        };
        leave(&db, account, next);
        let before = rows(&db);
        let ended = kept.end(8, Applied::Done, &mut || {});
        assert_eq!(ended, Err(SystemError::DamagedRow));
        assert_eq!(states(&db), ["pending"]);
        assert_eq!((rows(&db), audit::entries(&db)), (before, 0));
        // The other order is still there for the replay.
        let mut asked = 0;
        db.run_intents(8, |of, what| {
            assert!(of == account && *what == next);
            asked += 1;
            Applied::Done
        })
        .unwrap();
        assert_eq!(asked, 1);
        assert_eq!(states(&db), ["applied"]);
    }
}

/// A chain that takes no entry stops limits, and no kill of another account.
#[test]
fn an_order_that_fails_does_not_hold_up_another_account() {
    let dir = Dir::new();
    let db = dir.with_devices();
    with_alias(&db);
    revoke(&db, BENS);
    damage(&db, "UPDATE audit SET hash=x'00'");
    leave(&db, BEN, limit(7));
    leave(&db, ANNA, Order::AliasKill(ALIAS));
    let failed = db.run_intents(8, |_, _| Applied::Done);
    assert_eq!(failed, Err(SystemError::DamagedRow));
    assert_eq!(states(&db), ["pending", "applied"]);
    assert_eq!(alias_state(&db), "killed");
}

#[test]
fn the_replay_leaves_a_running_call_and_what_comes_after_it_alone() {
    let dir = Dir::new();
    let db = dir.with_devices();
    leave(&db, ANNA, limit(6));
    let running = order(&db, ANNA, limit(7), &mut || {});
    leave(&db, ANNA, limit(8));
    leave(&db, BEN, limit(9));
    let replay = |db: &SystemDb| db.run_intents(8, |_, _| Applied::Done).unwrap();
    replay(&db);
    assert_eq!(states(&db), ["applied", "pending", "pending", "applied"]);
    assert_eq!(running.end(8, Applied::Done, &mut || {}), Ok(Applied::Done));
    assert_eq!(quota(&db, ANNA).0, 7);
    replay(&db);
    assert_eq!(quota(&db, ANNA).0, 8);
    assert!(lock(&db.held).is_empty());
}

/// Otherwise the replay would put the older limit back over the newer one.
#[test]
fn a_running_call_waits_for_an_older_order_of_its_account() {
    let dir = Dir::new();
    let db = dir.with_devices();
    leave(&db, ANNA, limit(6));
    let running = order(&db, ANNA, limit(7), &mut || {});
    let answer = running.run(8, &mut |_, _| unreachable!(), &mut || {});
    assert_eq!(answer, Ok(Applied::Later));
    assert_eq!(states(&db), ["pending", "pending"]);
    db.run_intents(8, |_, _| Applied::Done).unwrap();
    assert_eq!(quota(&db, ANNA).0, 7);
}

/// Two replays at once: the second does not touch the account that the first works on. And no lock is held.
#[test]
fn a_replay_inside_a_replay_goes_on_with_the_others() {
    let dir = Dir::new();
    let db = dir.with_devices();
    leave(&db, ANNA, limit(6));
    leave(&db, ANNA, limit(7));
    leave(&db, BEN, limit(8));
    let inner = Cell::new(false);
    db.run_intents(8, |_, _| {
        assert!(db.writer.try_lock().is_ok() && db.reader.try_lock().is_ok());
        assert!(db.held.try_lock().is_ok());
        if !inner.replace(true) {
            db.run_intents(8, |account, _| {
                assert!(account == BEN);
                Applied::Done
            })
            .unwrap();
            assert_eq!(states(&db), ["pending", "pending", "applied"]);
        }
        Applied::Done
    })
    .unwrap();
    assert_eq!(states(&db), ["applied"; 3]);
    assert_eq!(quota(&db, ANNA).0, 7);
}

#[test]
fn an_applier_that_panics_leaves_the_order_to_the_next_replay() {
    let dir = Dir::new();
    let db = dir.with_devices();
    leave(&db, ANNA, limit(7));
    let panicked = catch_unwind(AssertUnwindSafe(|| {
        db.run_intents(8, |_, _| panic!("the store"))
    }));
    assert!(panicked.is_err());
    // The same in the call that gave the order.
    let running = order(&db, BEN, limit(8), &mut || {});
    let panicked = catch_unwind(AssertUnwindSafe(|| {
        running.run(8, &mut |_, _| panic!("the store"), &mut || {})
    }));
    assert!(panicked.is_err());
    assert_eq!(states(&db), ["pending", "pending"]);
    db.run_intents(8, |_, _| Applied::Done).unwrap();
    assert_eq!(states(&db), ["applied", "applied"]);
    assert_eq!((quota(&db, ANNA).0, quota(&db, BEN).0), (7, 8));
}

/// Which orders a child gives and at which step it stops, as `<step>:<scenario>:<directory>`.
const CHILD: &str = "SYSTEM_INTENT_CRASH";

/// The store of the crash test: a file for the limit and one for the label.
fn apply_in_files(dir: &Path, what: &Order) -> Applied {
    match what {
        Order::QuotaLimit { limit, .. } => {
            fs::write(dir.join("limit"), limit.get().to_string()).unwrap();
        }
        Order::AliasKill(_) => fs::write(dir.join("label"), "gone").unwrap(),
    }
    Applied::Done
}

fn child(value: &str) {
    let mut parts = value.splitn(3, ':');
    let mut next = || parts.next().unwrap();
    let left: Cell<usize> = Cell::new(next().parse().unwrap());
    let (scenario, dir) = (next(), PathBuf::from(next()));
    let mut step = || match left.get() {
        0 => std::process::abort(),
        n => left.set(n - 1),
    };
    let db = SystemDb::open(&dir.join("system.db")).unwrap();
    let mut apply = |_, what: &Order| apply_in_files(&dir, what);
    match scenario {
        "calls" => {
            for bytes in [7, 9] {
                let held = order(&db, ANNA, limit(bytes), &mut step);
                held.run(8, &mut apply, &mut step).unwrap();
            }
        }
        "kill" => {
            let held = order(&db, ANNA, Order::AliasKill(ALIAS), &mut step);
            held.run(8, &mut apply, &mut step).unwrap();
        }
        "replay" => db.run_intents_in_steps(8, &mut apply, &mut step).unwrap(),
        _ => unreachable!(),
    }
}

/// Stops a process after every step, then replays. Whatever the step: an order that was written ends as if
/// nothing had happened, and one that was not never was. A stopped process is not a power cut.
#[test]
fn a_crash_at_any_step_and_a_replay_end_as_a_run_without_a_crash() {
    if let Ok(value) = std::env::var(CHILD) {
        return child(&value);
    }
    // The steps of one order: 2 to write it, 1 after the store, 4 to end it, and 1 inside the change of a limit.
    for (scenario, steps) in [("calls", 16), ("kill", 7), ("replay", 14)] {
        for step in 0..=steps {
            let at = format!("{scenario}, step {step}");
            let dir = Dir::new();
            let db = dir.with_devices();
            with_alias(&db);
            if scenario == "replay" {
                leave(&db, ANNA, limit(7));
                leave(&db, ANNA, limit(9));
            }
            drop(db);
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "system::tests::intents::a_crash_at_any_step_and_a_replay_end_as_a_run_without_a_crash",
                    "--exact",
                ])
                .env(CHILD, format!("{step}:{scenario}:{}", dir.0.to_str().unwrap()))
                .output()
                .unwrap();
            // The last child comes to its end, so no step is left out.
            let signal = (step < steps).then_some(6);
            assert_eq!(output.status.signal(), signal, "{at}: {output:?}");
            assert_eq!(output.status.success(), step == steps, "{at}");

            let db = SystemDb::open(&dir.file()).unwrap();
            reverse_what_has_no_order(&db);
            let tables =
                |db: &SystemDb| (rows(db), states(db), alias_state(db), audit::entries(db));
            let store = |name| fs::read_to_string(dir.0.join(name)).ok();
            // Never a change without its mark and its entry, also before the replay.
            let applied = states(&db)
                .iter()
                .filter(|state| *state == "applied")
                .count();
            let limits = [1, 7, 9];
            if scenario == "kill" {
                assert_eq!(alias_state(&db), ["active", "killed"][applied], "{at}");
            } else {
                assert_eq!(quota(&db, ANNA).0, limits[applied], "{at}");
                assert_eq!(audit::entries(&db), i64::try_from(applied).unwrap(), "{at}");
            }

            let calls = RefCell::new(0);
            let replay = || {
                db.run_intents(8, |_, what| {
                    *calls.borrow_mut() += 1;
                    apply_in_files(&dir.0, what)
                })
                .unwrap();
            };
            replay();
            let written = states(&db).len();
            assert_eq!(states(&db), vec!["applied"; written], "{at}");
            if scenario == "kill" {
                assert_eq!(written, usize::from(step > 0), "{at}");
                assert_eq!(alias_state(&db), ["active", "killed"][written], "{at}");
                assert_eq!(store("label").is_some(), written == 1, "{at}");
                assert_eq!(audit::entries(&db), 0, "{at}");
            } else {
                assert_eq!(quota(&db, ANNA).0, limits[written], "{at}");
                let kept = (written > 0).then(|| limits[written].to_string());
                assert_eq!(store("limit"), kept, "{at}");
                assert_eq!(audit::entries(&db), i64::try_from(written).unwrap(), "{at}");
            }
            assert!(matches!(db.check_chain(), Ok(Chain::Whole(_))), "{at}");

            let (before, asked) = (tables(&db), *calls.borrow());
            replay();
            assert_eq!((tables(&db), *calls.borrow()), (before, asked), "{at}");
        }
    }
}
