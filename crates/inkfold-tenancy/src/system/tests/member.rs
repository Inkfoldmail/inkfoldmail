//! What a member may do in `system.db` (SCR-072, change 3 and test 5; SCR-071, decisions 5 and 7).

use std::panic::{AssertUnwindSafe, catch_unwind};

use super::intents::states;
use super::*;

const CARA: AccountId = AccountId([0xc3; 16]);
const CARAS: DeviceId = DeviceId([4; 16]);
const NEW: DeviceId = DeviceId([7; 16]);
const ANNAS_ALIAS: AliasId = AliasId([0xa0; 32]);
const ANNAS_KILLED: AliasId = AliasId([0xa9; 32]);
const BENS_ALIAS: AliasId = AliasId([0xb0; 32]);

/// Anna with two devices, an alias, one that is killed, a primary address and a catch-all; Ben, a member, with one device
/// and one alias; Cara, an administrator, with one device.
fn people(dir: &Dir) -> SystemDb {
    let db = dir.with_devices();
    let conn = lock(&db.writer);
    conn.execute_batch("INSERT INTO domain VALUES(1,'example.org','active','')")
        .unwrap();
    conn.execute(
        "INSERT INTO account VALUES(?1, 'canary-cara', 'admin', 'active', 1, 1, NULL, 1)",
        [CARA.0],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO device_index(device_id, account_uuid) VALUES(?1, ?2)",
        [CARAS.0, CARA.0],
    )
    .unwrap();
    for (id, account, kind, state) in [
        (ANNAS_KILLED.0, ANNA, "alias", "killed"),
        (ANNAS_ALIAS.0, ANNA, "alias", "active"),
        ([0xa1; 32], ANNA, "primary", "active"),
        ([0xa2; 32], ANNA, "catchall", "active"),
        (BENS_ALIAS.0, BEN, "alias", "active"),
    ] {
        conn.execute(
            "INSERT INTO address VALUES(?1, 1, ?2, ?3, ?4, NULL)",
            (id, account.0, kind, state),
        )
        .unwrap();
    }
    drop(conn);
    db
}

fn anna(db: &SystemDb) -> MemberScope<'_> {
    MemberScope::new(db, ANNA, ANNAS)
}

fn run(db: &SystemDb, sql: &str) {
    lock(&db.writer).execute_batch(sql).unwrap();
}

/// Every row that a call of this card could reach.
fn all(db: &SystemDb) -> Vec<(&'static str, Vec<Value>)> {
    let conn = lock(&db.writer);
    let mut found = Vec::new();
    for table in ["account", "device_index", "address", "intent", "audit"] {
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

/// Makes a call and checks that no byte of the database or of its log changed. The `-shm` is left out: each reader
/// changes it.
fn unchanged<T>(dir: &Dir, call: impl FnOnce() -> T) -> T {
    let bytes = || {
        let mut files = contents(dir);
        files.retain(|(path, _)| !path.to_str().unwrap().ends_with("-shm"));
        files
    };
    let before = bytes();
    let answer = call();
    assert!(bytes() == before, "a file changed");
    answer
}

fn stop(
    scope: &MemberScope<'_>,
    ids: &[DeviceId],
    in_account_db: &[DeviceId],
    web: &[DeviceId],
) -> Result<Vec<Revocation>, AdminError> {
    let mut found = None;
    scope
        .revoke(ids, in_account_db, web, |outcomes| {
            found = Some(outcomes.to_vec());
            true
        })?
        .unwrap();
    Ok(found.unwrap())
}

fn ordered<'a>(scope: &MemberScope<'a>, alias: AliasId) -> Kill<'a> {
    match scope.order_kill(alias).unwrap() {
        KillOrder::Ordered(kill) => kill,
        KillOrder::NotFound => panic!("not found"),
        KillOrder::Already => panic!("killed before"),
    }
}

fn is_killed(db: &SystemDb, AliasId(id): AliasId) -> bool {
    lock(&db.writer)
        .query_row(
            "SELECT state='killed' FROM address WHERE hmac_addr=?1",
            [id],
            |row| row.get(0),
        )
        .unwrap()
}

fn add(db: &SystemDb, DeviceId(device): DeviceId, AccountId(account): AccountId, revoked: bool) {
    lock(&db.writer)
        .execute(
            "INSERT INTO device_index(device_id, account_uuid, revoked) VALUES(?1, ?2, ?3)",
            (device, account, revoked),
        )
        .unwrap();
}

#[test]
fn inv_11_a_member_sees_the_own_aliases_and_devices_only() {
    let dir = Dir::new();
    let db = people(&dir);
    revoke(&db, ANNAS_OTHER);
    let aliases = |scope: &MemberScope<'_>| -> Vec<_> {
        let found = scope.aliases().unwrap();
        found.iter().map(|a| (a.id.0, a.killed)).collect()
    };
    let devices = |scope: &MemberScope<'_>| -> Vec<_> {
        let found = scope.devices().unwrap();
        found.iter().map(|d| (d.id.0, d.revoked)).collect()
    };
    let annas = [(ANNAS_ALIAS.0, false), (ANNAS_KILLED.0, true)];
    assert_eq!(aliases(&anna(&db)), annas);
    assert_eq!(
        devices(&anna(&db)),
        [(ANNAS.0, false), (ANNAS_OTHER.0, true)]
    );
    let ben = MemberScope::new(&db, BEN, BENS);
    assert_eq!(aliases(&ben), [(BENS_ALIAS.0, false)]);
    assert_eq!(devices(&ben), [(BENS.0, false)]);
    // An administrator is a member here, and no more.
    let cara = MemberScope::new(&db, CARA, CARAS);
    assert_eq!(aliases(&cara), []);
    assert_eq!(devices(&cara), [(CARAS.0, false)]);
}

/// A revoked device, another's, an unknown one, and an account that is not active.
#[test]
fn inv_4_who_may_not_call_reads_and_changes_nothing() {
    let dir = Dir::new();
    let db = people(&dir);
    let check = |account, device| {
        let scope = MemberScope::new(&db, account, device);
        let no = Some(AdminError::Forbidden);
        unchanged(&dir, || {
            assert_eq!(scope.aliases().err(), no);
            assert_eq!(scope.devices().err(), no);
            assert_eq!(scope.order_kill(ANNAS_ALIAS).err(), no);
            let answer = |_: &[Revocation]| unreachable!("no answer is written");
            assert_eq!(scope.revoke(&[ANNAS], &[NEW], &[], answer).err(), no);
        });
    };
    check(ANNA, BENS);
    check(ANNA, UNKNOWN);
    check(AccountId([0x99; 16]), ANNAS);
    // The door has seen the device alive.
    assert_eq!(anna(&db).devices().unwrap().len(), 2);
    revoke(&db, ANNAS);
    check(ANNA, ANNAS);
    for state in ["invited", "suspended", "offboarding", "deleted"] {
        run(&db, &format!("UPDATE account SET state='{state}'"));
        check(ANNA, ANNAS_OTHER);
    }
}

#[test]
fn a_kill_that_is_finished_stops_the_alias_and_one_that_is_cancelled_does_not() {
    let dir = Dir::new();
    let db = people(&dir);
    let kill = ordered(&anna(&db), ANNAS_ALIAS);
    // On disk, and the replay leaves it alone while the call runs.
    assert_eq!(states(&db), ["pending"]);
    db.run_intents(8, |_, _| unreachable!("a running call"))
        .unwrap();
    assert!(!is_killed(&db, ANNAS_ALIAS));
    assert_eq!(kill.cancel(), Ok(()));
    assert_eq!(states(&db), ["failed"]);
    assert!(!is_killed(&db, ANNAS_ALIAS));

    assert_eq!(ordered(&anna(&db), ANNAS_ALIAS).finish(), Ok(Applied::Done));
    assert_eq!(states(&db), ["failed", "applied"]);
    assert!(is_killed(&db, ANNAS_ALIAS) && !is_killed(&db, BENS_ALIAS));
    db.run_intents(8, |_, _| unreachable!("an ended order"))
        .unwrap();
    // What a member does alone is not in the log.
    assert_eq!(audit::entries(&db), 0);

    // Again: nothing to do, and nothing is written.
    let again = unchanged(&dir, || anna(&db).order_kill(ANNAS_ALIAS));
    assert!(matches!(again, Ok(KillOrder::Already)));
}

#[test]
fn a_kill_that_is_dropped_is_finished_by_the_replay() {
    let dir = Dir::new();
    let db = people(&dir);
    let panicked = catch_unwind(AssertUnwindSafe(|| {
        let _kill = ordered(&anna(&db), ANNAS_ALIAS);
        panic!("the store");
    }));
    assert!(panicked.is_err());
    let mut asked = 0;
    db.run_intents(8, |account, order| {
        assert!(account == ANNA && *order == Order::AliasKill(ANNAS_ALIAS.0));
        asked += 1;
        Applied::Done
    })
    .unwrap();
    assert_eq!(asked, 1);
    assert_eq!(states(&db), ["applied"]);
    assert!(is_killed(&db, ANNAS_ALIAS));
}

#[test]
fn a_kill_of_an_account_that_was_deleted_meanwhile_is_refused() {
    let dir = Dir::new();
    let db = people(&dir);
    let kill = ordered(&anna(&db), ANNAS_ALIAS);
    run(&db, "UPDATE account SET state='deleted'");
    assert_eq!(kill.finish(), Ok(Applied::Refused));
    assert_eq!(states(&db), ["failed"]);
    assert!(!is_killed(&db, ANNAS_ALIAS));
}

/// SCR-072, test 5: another member's alias is answered as an unknown one. So is an own address that is no alias.
#[test]
fn inv_11_only_an_own_alias_can_be_killed() {
    let dir = Dir::new();
    let db = people(&dir);
    for id in [
        BENS_ALIAS,
        AliasId([0xee; 32]),
        AliasId([0xa1; 32]),
        AliasId([0xa2; 32]),
    ] {
        let found = unchanged(&dir, || anna(&db).order_kill(id));
        assert!(matches!(found, Ok(KillOrder::NotFound)));
    }
}

/// SCR-061: a new `dir_key` changes every id. The old one finds nothing, and the new one the alias.
#[test]
fn a_kill_with_an_id_from_before_dir_key_changed_is_not_found() {
    let dir = Dir::new();
    let db = people(&dir);
    let old = anna(&db).aliases().unwrap()[0].id;
    let new = AliasId([0x5a; 32]);
    lock(&db.writer)
        .execute(
            "UPDATE address SET hmac_addr=?2 WHERE hmac_addr=?1",
            [old.0, new.0],
        )
        .unwrap();
    let found = unchanged(&dir, || anna(&db).order_kill(old));
    assert!(matches!(found, Ok(KillOrder::NotFound)));
    assert_eq!(ordered(&anna(&db), new).finish(), Ok(Applied::Done));
    assert!(is_killed(&db, new));
}

#[test]
fn a_damaged_alias_is_an_error_and_never_alive_or_killed() {
    let damaged = Some(AdminError::System(SystemError::DamagedRow));
    for (sql, id_is_whole) in [
        ("UPDATE address SET state='gone'", true),
        ("UPDATE address SET state=x'616374697665'", true),
        (
            "UPDATE address SET hmac_addr=x'a0' WHERE hmac_addr=x'",
            false,
        ),
        (
            "UPDATE address SET hmac_addr='a0' WHERE hmac_addr=x'",
            false,
        ),
    ] {
        let dir = Dir::new();
        let db = people(&dir);
        if id_is_whole {
            damage(&db, sql);
        } else {
            damage(&db, &format!("{sql}{}'", "a0".repeat(32)));
        }
        assert_eq!(anna(&db).aliases().err(), damaged, "{sql}");
        if id_is_whole {
            let killed = unchanged(&dir, || anna(&db).order_kill(ANNAS_ALIAS));
            assert_eq!(killed.err(), damaged, "{sql}");
        }
    }
}

#[test]
fn a_device_is_revoked_once_and_the_last_one_stays() {
    use Revocation::{LastDevice, NotFound, Revoked};
    let dir = Dir::new();
    let db = people(&dir);
    assert_eq!(
        stop(&anna(&db), &[ANNAS_OTHER], &[], &[]),
        Ok(vec![Revoked])
    );
    assert!(revoked(&db, ANNAS_OTHER) && !revoked(&db, ANNAS));
    let again = unchanged(&dir, || {
        stop(&anna(&db), &[ANNAS_OTHER, ANNAS, UNKNOWN], &[], &[])
    });
    assert_eq!(again, Ok(vec![Revoked, LastDevice, NotFound]));
    assert_eq!(audit::entries(&db), 0);
}

#[test]
fn of_two_devices_in_one_call_the_second_is_the_last() {
    use Revocation::{LastDevice, Revoked};
    for ids in [[ANNAS, ANNAS_OTHER], [ANNAS_OTHER, ANNAS]] {
        let dir = Dir::new();
        let db = people(&dir);
        // The calling device can be the first: the call goes on.
        let found = stop(&anna(&db), &ids, &[], &[]);
        assert_eq!(found, Ok(vec![Revoked, LastDevice]));
        assert!(revoked(&db, ids[0]) && !revoked(&db, ids[1]));
    }
}

/// SCR-071, decision 7: neither the web device nor a remembered browser is a device that is left.
#[test]
fn what_belongs_to_the_web_does_not_count_and_can_be_revoked() {
    use Revocation::{LastDevice, Revoked};
    let dir = Dir::new();
    let db = people(&dir);
    add(&db, NEW, ANNA, false);
    let web = [ANNAS_OTHER, NEW];
    let app = unchanged(&dir, || stop(&anna(&db), &[ANNAS], &[], &web));
    assert_eq!(app, Ok(vec![LastDevice]));
    assert_eq!(stop(&anna(&db), &web, &[], &web), Ok(vec![Revoked; 2]));
    assert!(!revoked(&db, ANNAS));
    // One that is not named as such is an app.
    let dir = Dir::new();
    let db = people(&dir);
    assert_eq!(stop(&anna(&db), &[ANNAS], &[], &[]), Ok(vec![Revoked]));
}

/// No app is left, and the web device calls. It goes all the same; the same device as an app would stay.
#[test]
fn a_web_device_is_revoked_also_with_no_app_left() {
    let dir = Dir::new();
    let db = people(&dir);
    revoke(&db, ANNAS);
    let scope = MemberScope::new(&db, ANNA, ANNAS_OTHER);
    let app = unchanged(&dir, || stop(&scope, &[ANNAS_OTHER], &[], &[]));
    assert_eq!(app, Ok(vec![Revocation::LastDevice]));
    let web = stop(&scope, &[ANNAS_OTHER], &[], &[ANNAS_OTHER]);
    assert_eq!(web, Ok(vec![Revocation::Revoked]));
    assert!(revoked(&db, ANNAS_OTHER));
}

#[test]
fn a_call_revokes_at_most_16_ids() {
    let dir = Dir::new();
    let db = people(&dir);
    let mut ids = vec![UNKNOWN; 15];
    ids.push(ANNAS_OTHER);
    let mut more = ids.clone();
    more.push(ANNAS_OTHER);
    let refused = unchanged(&dir, || {
        anna(&db).revoke(&more, &[], &[], |_| unreachable!("no answer is written"))
    });
    assert_eq!(refused, Ok(Err(JoinRefusal::Shape)));
    let mut expected = vec![Revocation::NotFound; 15];
    expected.push(Revocation::Revoked);
    assert_eq!(stop(&anna(&db), &ids, &[], &[]), Ok(expected));
}

/// Without this, a member's last working device could go because of a row that is no device.
#[test]
fn a_damaged_id_is_no_device_that_is_left() {
    let dir = Dir::new();
    let db = people(&dir);
    damage(&db, DAMAGE);
    let found = unchanged(&dir, || stop(&anna(&db), &[ANNAS], &[], &[]));
    assert_eq!(found, Ok(vec![Revocation::LastDevice]));
    assert_eq!(anna(&db).devices().unwrap().len(), 1);
}

/// SCR-071, decision 5: a device whose link stopped halfway.
#[test]
fn an_id_that_only_the_store_has_gets_one_revoked_row() {
    let dir = Dir::new();
    let db = people(&dir);
    let not_there = unchanged(&dir, || stop(&anna(&db), &[NEW], &[ANNAS], &[]));
    assert_eq!(not_there, Ok(vec![Revocation::NotFound]));
    let before = all(&db).len();
    let store = [ANNAS, ANNAS_OTHER, NEW];
    let first = stop(&anna(&db), &[NEW], &store, &[]);
    assert_eq!(first, Ok(vec![Revocation::Revoked]));
    let found = db.device(NEW).unwrap().unwrap();
    assert!(found.account == ANNA && found.revoked);
    assert_eq!(all(&db).len(), before + 1);
    let again = unchanged(&dir, || stop(&anna(&db), &[NEW], &store, &[]));
    assert_eq!(again, Ok(vec![Revocation::Revoked]));
}

/// SCR-072, test 5: alive or revoked, in the list of the store or not.
#[test]
fn inv_11_the_device_of_another_account_is_not_found_and_stays() {
    let dir = Dir::new();
    let db = people(&dir);
    add(&db, NEW, BEN, true);
    for store in [&[][..], &[BENS, NEW]] {
        let found = unchanged(&dir, || stop(&anna(&db), &[BENS, NEW], store, &[]));
        assert_eq!(found, Ok(vec![Revocation::NotFound; 2]));
    }
}

#[test]
fn an_answer_that_fails_revokes_nothing() {
    let dir = Dir::new();
    let db = people(&dir);
    let failed = unchanged(&dir, || {
        anna(&db).revoke(&[ANNAS_OTHER, NEW], &[NEW], &[], |outcomes| {
            assert_eq!(outcomes, [Revocation::Revoked; 2]);
            false
        })
    });
    assert_eq!(failed, Err(AdminError::NoAnswer));
}

/// Over one value, where the lock of the writer orders the two, and over two, where `SQLite` does.
#[test]
fn of_two_devices_that_revoke_each_other_one_is_left() {
    let dir = Dir::new();
    let db = people(&dir);
    let other = SystemDb::open(&dir.file()).unwrap();
    for round in 0..1000 {
        run(&db, "UPDATE device_index SET revoked=0");
        let start = Barrier::new(2);
        let act = |db, by, target| {
            start.wait();
            stop(&MemberScope::new(db, ANNA, by), &[target], &[], &[])
        };
        let second = [&db, &other][round % 2];
        let answers = std::thread::scope(|scope| {
            let first = scope.spawn(|| act(&db, ANNAS, ANNAS_OTHER));
            let second = act(second, ANNAS_OTHER, ANNAS);
            [first.join().unwrap(), second]
        });
        let done = Ok(vec![Revocation::Revoked]);
        let left = [revoked(&db, ANNAS), revoked(&db, ANNAS_OTHER)];
        let expected = match left {
            [false, true] => [done, Err(AdminError::Forbidden)],
            [true, false] => [Err(AdminError::Forbidden), done],
            _ => panic!("round {round}: {left:?}"),
        };
        assert_eq!(answers, expected, "round {round}");
    }
}

/// Numbers that look random and are the same in each run (`SplitMix64`).
struct Numbers(u64);

impl Numbers {
    fn below(&mut self, end: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut n = self.0;
        n = (n ^ (n >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        n = (n ^ (n >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        usize::try_from((n ^ (n >> 31)) % u64::try_from(end).unwrap()).unwrap()
    }

    fn some(&mut self, most: usize) -> Vec<DeviceId> {
        (0..self.below(most + 1))
            .map(|_| device(self.below(POOL)))
            .collect()
    }
}

const POOL: usize = 10;

fn device(n: usize) -> DeviceId {
    DeviceId([u8::try_from(n).unwrap() + 0x20; 16])
}

/// Three accounts and ten ids, each of them somebody's, alive or revoked, or nobody's; then one call with ids, a list of
/// the store and a list of the web that are all mixed. The expected answer is worked out on a map.
#[test]
fn inv_11_whatever_the_ids_a_member_reaches_the_own_rows_only() {
    let people_ids = [ANNA, BEN, CARA];
    let dir = Dir::new();
    let db = people(&dir);
    let mut seen = [0; 4];
    for round in 0..500 {
        let mut numbers = Numbers(round);
        // Whose the device is, and whether it is revoked.
        let mut map: Vec<Option<(usize, bool)>> = (0..POOL)
            .map(|_| match numbers.below(4) {
                3 => None,
                owner => Some((owner, numbers.below(3) == 0)),
            })
            .collect();
        let (by, caller) = (numbers.below(POOL), numbers.below(3));
        // Else most calls would be refused at the door.
        if numbers.below(6) > 0 {
            map[by] = Some((caller, false));
        }
        run(
            &db,
            "BEGIN; DELETE FROM device_index; DELETE FROM intent; UPDATE address SET state='active'",
        );
        for (n, row) in map.iter().enumerate() {
            if let Some((owner, revoked)) = row {
                add(&db, device(n), people_ids[*owner], *revoked);
            }
        }
        run(&db, "COMMIT");
        let scope = MemberScope::new(&db, people_ids[caller], device(by));
        let (ids, store, web) = (numbers.some(6), numbers.some(8), numbers.some(3));
        let before = all(&db);
        let answer = stop(&scope, &ids, &store, &web);
        if map[by] != Some((caller, false)) {
            assert_eq!(answer, Err(AdminError::Forbidden), "round {round}");
            assert!(all(&db) == before, "round {round}");
            seen[3] += 1;
            continue;
        }
        let mut expected = Vec::new();
        for id in &ids {
            let n = usize::from(id.0[0]) - 0x20;
            let apps = (0..POOL)
                .filter(|n| map[*n] == Some((caller, false)) && !web.contains(&device(*n)))
                .collect::<Vec<_>>();
            let outcome = match map[n] {
                Some((owner, _)) if owner != caller => Revocation::NotFound,
                None if !store.contains(id) => Revocation::NotFound,
                Some((_, false)) if apps == [n] => Revocation::LastDevice,
                // Only the web is left, and this is part of it; or another app is.
                _ => Revocation::Revoked,
            };
            if outcome == Revocation::Revoked {
                map[n] = Some((caller, true));
            }
            seen[outcome as usize] += 1;
            expected.push(outcome);
        }
        assert_eq!(answer, Ok(expected), "round {round}");
        for (n, row) in map.iter().enumerate() {
            let found = db.device(device(n)).unwrap();
            let found = found.map(|found| (found.account.0, found.revoked));
            let row = row.map(|(owner, revoked)| (people_ids[owner].0, revoked));
            assert_eq!(found, row, "round {round}");
        }
        let others = |rows: Vec<(&'static str, Vec<Value>)>| -> Vec<_> {
            rows.into_iter()
                .filter(|(table, _)| *table != "device_index")
                .collect()
        };
        assert!(others(all(&db)) == others(before), "round {round}");

        // A kill by the same caller, if the device is still alive.
        let alias = [ANNAS_ALIAS, BENS_ALIAS][numbers.below(2)];
        let own = [ANNAS_ALIAS, BENS_ALIAS].get(caller) == Some(&alias);
        let before = all(&db);
        match scope.order_kill(alias) {
            Err(error) => {
                assert_eq!(error, AdminError::Forbidden);
                assert_eq!(map[by], Some((caller, true)), "round {round}");
                assert!(all(&db) == before, "round {round}");
            }
            Ok(KillOrder::Ordered(kill)) => {
                assert!(own, "round {round}");
                assert_eq!(kill.finish(), Ok(Applied::Done));
                assert_eq!(is_killed(&db, ANNAS_ALIAS), alias == ANNAS_ALIAS);
                assert_eq!(is_killed(&db, BENS_ALIAS), alias == BENS_ALIAS);
            }
            Ok(_) => {
                assert!(!own && all(&db) == before, "round {round}");
            }
        }
    }
    assert!(seen.iter().all(|count| *count > 30), "{seen:?}");
}

/// What a child does and at which step it stops, as `<step>:<call>:<directory>`.
const CHILD: &str = "SYSTEM_MEMBER_CRASH";

/// The whole path of a call. A file stands in for the label, which the store commits between the two halves of a kill.
fn act(dir: &Path, call: &str, step: &mut dyn FnMut()) -> SystemDb {
    let db = SystemDb::open(&dir.join("system.db")).unwrap();
    let scope = MemberScope::new(&db, ANNA, ANNAS);
    if call == "revoke" {
        let ids = [ANNAS_OTHER, NEW];
        scope
            .revoke_in_steps(
                &ids,
                &[NEW],
                &[],
                |outcomes| {
                    assert_eq!(outcomes, [Revocation::Revoked; 2]);
                    true
                },
                step,
            )
            .unwrap()
            .unwrap();
        return db;
    }
    let KillOrder::Ordered(kill) = scope.order_kill_in_steps(ANNAS_ALIAS, step).unwrap() else {
        panic!("no order");
    };
    let (label, answer) = if call == "finish" {
        fs::write(dir.join("label"), "gone").unwrap();
        (true, Applied::Done)
    } else {
        (false, Applied::Refused)
    };
    step();
    assert_eq!(kill.end_in_steps(answer, step), Ok(answer));
    assert_eq!(dir.join("label").exists(), label);
    db
}

/// Stops a process after every step, then replays. A kill whose order was written ends as one without a crash, and one
/// whose order was not never was; a cancelled one lives on only once its end is on disk. A stopped process is not a power cut.
#[test]
fn a_crash_at_any_step_leaves_a_whole_call_or_none() {
    if let Ok(value) = std::env::var(CHILD) {
        let mut parts = value.splitn(3, ':');
        let mut next = || parts.next().unwrap();
        let mut left: usize = next().parse().unwrap();
        let call = next();
        act(Path::new(next()), call, &mut || {
            if left == 0 {
                std::process::abort();
            }
            left -= 1;
        });
        return;
    }
    // Of a kill: 3 to order it, 1 after the store, 4 to end it. Of a revocation: 1, 1 for each id, 1 after the answer, 1
    // after the commit.
    for (call, steps) in [("finish", 8), ("cancel", 8), ("revoke", 5)] {
        for step in 0..=steps {
            let at = format!("{call}, step {step}");
            let dir = Dir::new();
            let before = all(&people(&dir));
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "system::tests::member::a_crash_at_any_step_leaves_a_whole_call_or_none",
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
            // The last step comes after the last commit.
            let ended = step + 1 >= steps;
            if call == "revoke" {
                let both = [ANNAS_OTHER, NEW].map(|id| db.device(id).unwrap());
                if ended {
                    assert!(both.iter().all(|found| found.unwrap().revoked), "{at}");
                } else {
                    assert!(all(&db) == before, "{at}");
                }
                drop(db);
                // Made again, it ends as an unbroken one, whether it was there or not.
                let again = all(&act(&dir.0, call, &mut || {}));
                let whole = Dir::new();
                drop(people(&whole));
                assert!(again == all(&act(&whole.0, call, &mut || {})), "{at}");
                continue;
            }
            // The third step comes after the commit of the order.
            let written = step >= 2;
            let state = match (written, ended, call) {
                (false, ..) => vec![],
                (true, false, _) => vec!["pending"],
                (true, true, "finish") => vec!["applied"],
                (true, true, _) => vec!["failed"],
            };
            assert_eq!(states(&db), state, "{at}");
            assert_eq!(
                is_killed(&db, ANNAS_ALIAS),
                ended && call == "finish",
                "{at}"
            );
            let mut asked = 0;
            for _ in 0..2 {
                db.run_intents(8, |_, _| {
                    asked += 1;
                    Applied::Done
                })
                .unwrap();
            }
            assert_eq!(asked, usize::from(written && !ended), "{at}");
            let killed = written && !(ended && call == "cancel");
            assert_eq!(is_killed(&db, ANNAS_ALIAS), killed, "{at}");
            assert!(!is_killed(&db, BENS_ALIAS), "{at}");
            assert_eq!(audit::entries(&db), 0, "{at}");
        }
    }
}

/// Not a check: prints what the calls cost with 250 accounts, 1,000 devices and 1,000 aliases.
/// `cargo test -p inkfold-tenancy --release -- --ignored --nocapture the_cost_of_a_member`
#[test]
#[ignore = "a measurement"]
fn the_cost_of_a_member() {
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
         INSERT INTO device_index(device_id, account_uuid, cert_serial, revoked) SELECT randomblob(16),uuid,NULL,0 FROM account, (VALUES(1),(2),(3),(4)) WHERE login LIKE 'm%'; \
         INSERT INTO address SELECT randomblob(32),1,uuid,'alias','active',NULL FROM account, (VALUES(1),(2),(3),(4))",
    );
    for n in 0..14 {
        add(&db, device(n), ANNA, false);
    }
    let scope = anna(&db);
    time("aliases", &mut || drop(scope.aliases().unwrap()));
    time("devices", &mut || drop(scope.devices().unwrap()));
    time("a kill, ordered and finished", &mut || {
        ordered(&scope, ANNAS_ALIAS).finish().unwrap();
    });
    let most: Vec<_> = (0..14).map(device).collect();
    time("14 devices revoked in one call", &mut || {
        stop(&scope, &most, &[], &[]).unwrap();
    });
    time("the same again", &mut || {
        stop(&scope, &most, &[], &[]).unwrap();
    });
    drop(db);
    println!("{} bytes", fs::metadata(dir.file()).unwrap().len());
}
