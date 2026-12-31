//! Card T35a: revoking another's devices and beginning an offboarding (SCR-073, changes 3 and 4).

use super::*;

const EDDAS: DeviceId = DeviceId([6; 16]);

/// [`people`], with a device for Edda, a primary address and a killed alias of Ben, and an address of Cara.
fn everyone(dir: &Dir) -> SystemDb {
    let db = people(dir);
    lock(&db.writer)
        .execute_batch("INSERT INTO domain VALUES(1,'example.org','active','')")
        .unwrap();
    lock(&db.writer)
        .execute(
            "INSERT INTO device_index(device_id, account_uuid) VALUES(?1, ?2)",
            [EDDAS.0, EDDA.0],
        )
        .unwrap();
    for (hmac, account, kind, state) in [
        ([1u8; 32], BEN, "primary", "active"),
        ([2; 32], BEN, "alias", "killed"),
        ([3; 32], CARA, "primary", "active"),
    ] {
        lock(&db.writer)
            .execute(
                "INSERT INTO address VALUES(?1, 1, ?2, ?3, ?4, NULL)",
                rusqlite::params![hmac, account.0, kind, state],
            )
            .unwrap();
    }
    db
}

/// The accounts with a device that is revoked, one for each such device.
fn revoked(db: &SystemDb) -> Vec<[u8; 16]> {
    lock(&db.writer)
        .prepare("SELECT account_uuid FROM device_index WHERE revoked IS NOT 0 ORDER BY 1")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// The state of each address, in the order of [`everyone`].
fn addresses(db: &SystemDb) -> Vec<String> {
    lock(&db.writer)
        .prepare("SELECT state FROM address ORDER BY hmac_addr")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

const UNTOUCHED: [&str; 3] = ["active", "killed", "active"];
const BEN_KILLED: [&str; 3] = ["killed", "killed", "active"];

fn revoke_one(scope: &AdminScope<'_>, id: DeviceId) -> Result<Outcome, AdminError> {
    let mut found = None;
    scope.revoke_devices(&[id], 8, |outcomes| {
        assert_eq!(outcomes.len(), 1);
        found = Some(outcomes[0]);
        true
    })?;
    Ok(found.unwrap())
}

fn offboard(scope: &AdminScope<'_>, account: AccountId) -> Result<Outcome, AdminError> {
    let mut found = None;
    scope.offboard(&[account], 8, |outcomes| {
        assert_eq!(outcomes.len(), 1);
        found = Some(outcomes[0]);
        true
    })?;
    Ok(found.unwrap())
}

fn device_of(account: AccountId) -> DeviceId {
    match account {
        ANNA => ANNAS_OTHER,
        BEN => BENS,
        CARA => CARAS,
        DORA => DORAS,
        EDDA => EDDAS,
        _ => UNKNOWN,
    }
}

#[test]
fn inv_11_who_may_revoke_whose_device() {
    each_case(|case| {
        let db = case.db;
        lock(&db.writer)
            .execute_batch("UPDATE device_index SET revoked=0")
            .unwrap();
        // Edda's row is made once. A device out of reach is answered as one that nobody has.
        lock(&db.writer)
            .execute(
                "INSERT OR IGNORE INTO device_index(device_id, account_uuid) VALUES(?1, ?2)",
                [EDDAS.0, EDDA.0],
            )
            .unwrap();
        let expected = if case.reached.is_ok() { Ok(()) } else { GONE };
        let id = device_of(case.target);
        case.check(expected, |scope| revoke_one(scope, id).unwrap());
        if expected.is_ok() {
            assert_eq!(revoked(db), [case.target.0]);
            let entry = told(case.actor, "deviceRevoked", case.target, &id.0);
            assert_eq!(log(db), [entry]);
        } else {
            assert_eq!(revoked(db), [[0; 16]; 0]);
        }
    });
}

#[test]
fn inv_11_who_may_offboard_whom_from_which_state() {
    each_case(|case| {
        lock(&case.db.writer)
            .execute_batch("UPDATE device_index SET revoked=0")
            .unwrap();
        let state = if case.open() {
            Ok(())
        } else {
            Err(Refusal::State)
        };
        let expected = case.reached.and(state);
        let devices: i64 = lock(&case.db.writer)
            .query_row(
                "SELECT count(*) FROM device_index WHERE account_uuid=?1",
                [case.target.0],
                |row| row.get(0),
            )
            .unwrap();
        case.check(expected, |scope| offboard(scope, case.target).unwrap());
        if expected.is_ok() {
            assert_eq!(stored(case.db, case.target).1, "offboarding");
            let entry = told(case.actor, "offboardingStarted", case.target, &[]);
            assert_eq!(log(case.db), [entry]);
            assert!(devices > 0, "the target has no device to revoke");
            let rows = usize::try_from(devices).unwrap();
            assert_eq!(revoked(case.db), vec![case.target.0; rows]);
        }
    });
}

#[test]
fn inv_4_a_member_and_an_outsider_revoke_and_offboard_nothing() {
    let dir = Dir::new();
    let db = everyone(&dir);
    put(&db, DORA, "state", "suspended");
    revoke(&db, ANNAS_OTHER);
    let before = bytes(&dir);
    for (actor, device) in OUTSIDE {
        let scope = AdminScope::new(&db, actor, device);
        for target in [ANNA, BEN, CARA, DORA, NOBODY] {
            let forbidden = Err(AdminError::Forbidden);
            assert_eq!(revoke_one(&scope, device_of(target)), forbidden);
            assert_eq!(offboard(&scope, target), forbidden);
        }
    }
    unchanged(&dir, &before);
}

#[test]
fn a_call_of_revocations_takes_the_last_device_and_tells_of_each_once() {
    let dir = Dir::new();
    let db = everyone(&dir);
    let scope = AdminScope::new(&db, CARA, CARAS);
    // Ben's only device; an unknown one; an owner's, which Cara does not reach; Ben's again.
    let ids = [BENS, UNKNOWN, DORAS, BENS];
    for _ in 0..2 {
        let mut outcomes = vec![];
        scope
            .revoke_devices(&ids, 8, |found| {
                outcomes = found.to_vec();
                true
            })
            .unwrap();
        assert_eq!(outcomes, [Ok(()), GONE, GONE, Ok(())]);
        assert_eq!(revoked(&db), [BEN.0]);
        assert_eq!(log(&db), [told(CARA, "deviceRevoked", BEN, &BENS.0)]);
        let page = scope.log(None, 2, None).unwrap();
        assert_eq!(page.list.len(), 1);
        assert_eq!(page.list[0].action, "deviceRevoked");
        assert!(page.list[0].role.is_none() && page.list[0].quota.is_none());
    }
    // Neither the account nor its addresses are touched.
    assert_eq!(stored(&db, BEN).1, "active");
    assert_eq!(addresses(&db), UNTOUCHED);
}

#[test]
fn offboarding_ends_every_way_in_and_leaves_the_mailbox_and_a_waiting_limit() {
    let dir = Dir::new();
    let db = everyone(&dir);
    let mail = Dir::new();
    fs::write(mail.0.join("mail.db"), b"canary mail").unwrap();
    let before = contents(&mail);
    let scope = AdminScope::new(&db, ANNA, ANNAS);
    let later = scope.order_limit(BEN, limit(9), 8, |_, _| Applied::Later);
    assert_eq!(later, Ok(Ok(Applied::Later)));

    assert_eq!(offboard(&scope, BEN), Ok(Ok(())));
    assert_eq!(
        stored(&db, BEN),
        ("member".into(), "offboarding".into(), 1, 8)
    );
    assert_eq!(revoked(&db), [BEN.0]);
    assert_eq!(addresses(&db), BEN_KILLED);
    assert_eq!(log(&db), [told(ANNA, "offboardingStarted", BEN, &[])]);
    let page = scope.log(None, 1, None).unwrap();
    assert_eq!(page.list[0].action, "offboardingStarted");
    assert!(contents(&mail) == before, "a mailbox file changed");

    // No way back.
    let state = Some(AccountState::Active);
    let back = set(&scope, Change { state, ..NOTHING });
    assert_eq!(back, Ok(Err(Refusal::State)));
    assert_eq!(offboard(&scope, BEN), Ok(Err(Refusal::State)));

    // The limit that waited may still take effect, which does no harm.
    assert_eq!(states(&db), ["pending"]);
    db.run_intents(9, |_, _| Applied::Done).unwrap();
    assert_eq!(stored(&db, BEN).2, 9);
    assert_eq!(stored(&db, BEN).1, "offboarding");
}

#[test]
fn a_revocation_or_offboarding_without_its_answer_or_its_entry_is_not_done() {
    let dir = Dir::new();
    let db = everyone(&dir);
    let scope = AdminScope::new(&db, ANNA, ANNAS);
    let before = bytes(&dir);
    let failed = scope.revoke_devices(&[BENS], 8, |_| false);
    assert_eq!(failed, Err(AdminError::NoAnswer));
    let failed = scope.offboard(&[BEN], 8, |_| false);
    assert_eq!(failed, Err(AdminError::NoAnswer));
    unchanged(&dir, &before);

    add_damaged_end(&db);
    let before = bytes(&dir);
    let damaged = Err(AdminError::System(SystemError::DamagedRow));
    assert_eq!(revoke_one(&scope, BENS), damaged);
    assert_eq!(offboard(&scope, BEN), damaged);
    unchanged(&dir, &before);
}

/// A failure on a later account of the list takes back what was done to the earlier ones.
#[test]
fn a_failure_on_a_later_account_offboards_nobody() {
    let dir = Dir::new();
    let db = everyone(&dir);
    lock(&db.writer)
        .execute_batch(
            "CREATE TEMP TRIGGER later BEFORE UPDATE ON main.account WHEN old.login='canary-cara' \
             BEGIN SELECT RAISE(ABORT, 'later'); END",
        )
        .unwrap();
    let scope = AdminScope::new(&db, ANNA, ANNAS);
    let failed = scope.offboard(&[BEN, CARA], 8, |_| true);
    assert!(matches!(failed, Err(AdminError::System(_))), "{failed:?}");
    assert_eq!(stored(&db, BEN).1, "active");
    assert_eq!(revoked(&db), [[0; 16]; 0]);
    assert_eq!(addresses(&db), UNTOUCHED);
    assert_eq!(log(&db), []);
}

/// An end of the audit chain that no entry can follow.
fn add_damaged_end(db: &SystemDb) {
    lock(&db.writer)
        .execute_batch("INSERT INTO audit VALUES(9, x'00', NULL, 'x', NULL, x'00', x'00')")
        .unwrap();
}

/// Two owners revoke each other's only device at the same moment. The second comes from a revoked device.
#[test]
fn one_owner_can_still_log_in() {
    let dir = Dir::new();
    let db = everyone(&dir);
    revoke(&db, ANNAS_OTHER);
    let other = SystemDb::open(&dir.file()).unwrap();
    for round in 0..1000 {
        lock(&db.writer)
            .execute(
                "UPDATE device_index SET revoked=0 WHERE device_id IN (?1, ?2)",
                [ANNAS.0, DORAS.0],
            )
            .unwrap();
        let start = Barrier::new(2);
        let run = |db, actor, device, target| {
            let scope = AdminScope::new(db, actor, device);
            start.wait();
            revoke_one(&scope, target)
        };
        // Over one value, where the lock of the writer orders them, and over two, where SQLite does.
        let second = [&db, &other][round % 2];
        let answers = std::thread::scope(|scope| {
            let first = scope.spawn(|| run(&db, ANNA, ANNAS, DORAS));
            let second = run(second, DORA, DORAS, ANNAS);
            [first.join().unwrap(), second]
        });
        let anna = db.device(ANNAS).unwrap().unwrap().revoked;
        let dora = db.device(DORAS).unwrap().unwrap().revoked;
        assert_ne!(anna, dora, "round {round}");
        let forbidden = Err(AdminError::Forbidden);
        let expected = if dora {
            [Ok(Ok(())), forbidden]
        } else {
            [forbidden, Ok(Ok(()))]
        };
        assert_eq!(answers, expected, "round {round}");
    }
    assert!(matches!(db.check_chain(), Ok(Chain::Whole(_))));
}

const CRASH: &str = "SYSTEM_OFFBOARD_CRASH";

/// Stops a process after every step of a call for two accounts: the caller checked; of each the state, the devices,
/// the addresses and the entry; then the answer and the commit. Everything or nothing is there, of both. A stopped
/// process is not a power cut.
#[test]
fn a_crash_at_any_step_offboards_wholly_or_not_at_all() {
    if let Ok(value) = std::env::var(CRASH) {
        let (left, path) = value.split_once(':').unwrap();
        let mut left: usize = left.parse().unwrap();
        let db = SystemDb::open(Path::new(path)).unwrap();
        AdminScope::new(&db, ANNA, ANNAS)
            .offboard_in_steps(&[BEN, CARA], 8, |_| true, &mut || {
                if left == 0 {
                    std::process::abort();
                }
                left -= 1;
            })
            .unwrap();
        return;
    }
    for step in 0..=11 {
        let dir = Dir::new();
        drop(everyone(&dir));
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "system::tests::admin::offboard::a_crash_at_any_step_offboards_wholly_or_not_at_all",
                "--exact",
            ])
            .env(CRASH, format!("{step}:{}", dir.file().to_str().unwrap()))
            .output()
            .unwrap();
        let signal = (step < 11).then_some(6);
        assert_eq!(output.status.signal(), signal, "{step}: {output:?}");
        assert_eq!(output.status.success(), step == 11, "{step}");

        let db = SystemDb::open(&dir.file()).unwrap();
        // Only the last step is after the commit.
        let done = step >= 10;
        let found = (&*stored(&db, BEN).1, revoked(&db), addresses(&db), log(&db));
        let expected = if done {
            let entries = [BEN, CARA].map(|who| told(ANNA, "offboardingStarted", who, &[]));
            let devices = vec![BEN.0, CARA.0];
            ("offboarding", devices, ["killed"; 3], entries.to_vec())
        } else {
            ("active", vec![], UNTOUCHED, vec![])
        };
        assert_eq!((found.0, found.1), (expected.0, expected.1), "{step}");
        assert_eq!(found.2, expected.2, "{step}");
        assert_eq!(found.3, expected.3, "{step}");
        let cara = if done { "offboarding" } else { "active" };
        assert_eq!(stored(&db, CARA).1, cara, "{step}");
    }
}
