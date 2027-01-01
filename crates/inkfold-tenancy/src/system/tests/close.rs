//! Task card T30c: the closing of `system.db` after a restore (SCR-078, R1 and R6; tests 4 and 5).

use std::os::unix::fs::symlink;
use std::path::Path;

use super::*;

const NOW: i64 = 1_798_502_400;
/// Of a suspended account, and of an invited one that has used its invite.
const SUSPENDED: DeviceId = DeviceId([0xe5; 16]);
const INVITED: DeviceId = DeviceId([0xd4; 16]);

fn mark(dir: &Dir) -> SystemAfterRestore {
    fs::write(dir.0.join("closing"), "").unwrap();
    SystemAfterRestore::found(&dir.0).unwrap().unwrap()
}

/// Every row of the three tables that matter here.
fn all(db: &SystemDb) -> Vec<Vec<Value>> {
    let mut found = rows(db);
    let conn = lock(&db.writer);
    let mut statement = conn.prepare("SELECT * FROM invite ORDER BY 1").unwrap();
    let columns = statement.column_count();
    let read = statement
        .query_map([], |row| (0..columns).map(|i| row.get(i)).collect())
        .unwrap();
    found.extend(read.map(Result::unwrap));
    found
}

/// Anna's and Ben's devices, Ben's revoked; an unused invite by Anna with a time to come, and a used one; a device
/// of a suspended account and one of the invited account that used its invite.
fn before(dir: &Dir) -> SystemDb {
    let db = dir.with_devices();
    assert_eq!(revoke(&db, BENS), Revoked::Now);
    let conn = lock(&db.writer);
    for (n, used) in [(0xc3_u8, None), (0xd4, Some(NOW - 1))] {
        conn.execute(
            "INSERT INTO account VALUES(?1, ?2, 'member', 'invited', 1, 1, NULL, 1)",
            ([n; 16], format!("login-{n}")),
        )
        .unwrap();
        conn.execute(
            "INSERT INTO invite VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
            (
                [n; 16],
                [n; 32],
                ANNA.0,
                NOW + 100,
                used,
                used.map(|_| [n; 32]),
            ),
        )
        .unwrap();
    }
    conn.execute(
        "INSERT INTO account VALUES(?1, 'eve', 'member', 'suspended', 1, 1, NULL, 1)",
        [[0xe5_u8; 16]],
    )
    .unwrap();
    for (DeviceId(device), account) in [(SUSPENDED, [0xe5_u8; 16]), (INVITED, [0xd4; 16])] {
        conn.execute(
            "INSERT INTO device_index(device_id, account_uuid) VALUES(?1, ?2)",
            [device, account],
        )
        .unwrap();
    }
    drop(conn);
    db
}

fn assert_closed(db: &SystemDb) {
    for device in [ANNAS, ANNAS_OTHER, BENS, SUSPENDED, INVITED] {
        assert!(revoked(db, device));
    }
    assert!(db.device(UNKNOWN).unwrap().is_none());
    assert!(db.invite(&[0xc3; 32], NOW).unwrap().is_none());
    assert!(db.invite(&[0xd4; 32], NOW).unwrap().is_some());
}

#[test]
fn a_closing_revokes_every_device_and_ends_the_unused_invites() {
    let dir = Dir::new();
    let db = before(&dir);
    assert!(db.invite(&[0xc3; 32], NOW).unwrap().is_some());
    let mut expected = all(&db);
    let entries = audit::entries(&db);
    let mark = mark(&dir);

    assert_eq!(db.close_all(&mark), Ok(4));
    assert_closed(&db);
    // Only the flag of a device and the end of the unused invite have changed. The accounts are rows 0 to 4.
    for row in &mut expected[5..10] {
        row[3] = Value::Integer(1);
    }
    expected[10][3] = Value::Integer(0);
    assert_eq!(all(&db), expected);
    assert_eq!(audit::entries(&db), entries);
    assert!(dir.0.join("closing").is_file());

    assert_eq!(db.close_all(&mark), Ok(0));
    assert_eq!(all(&db), expected);
    mark.finish().unwrap();
    assert!(!dir.0.join("closing").exists());
    assert!(dir.file().is_file());
}

/// `created_by` is `NULL` in the founder's invite, and `inkfoldmail init` finds it by that, not by its time.
#[test]
fn init_still_removes_the_founding_invite_that_a_closing_has_ended() {
    let dir = Dir::new();
    let founding = Founding::create(&dir.file(), 5).unwrap();
    let invite = NewInvite {
        account: ANNA,
        has_folder: false,
        key: [7; 32],
        login: "anna@example.org".into(),
        role: Role::Owner,
        quota: QuotaLimit::new(5).unwrap(),
        outbound_per_day: QuotaLimit::new(6).unwrap(),
        lifetime: Lifetime::new(100).unwrap(),
    };
    let domains = names(&["example.org"]);
    founding
        .found(&dir_key(), &domains, &invite, NOW)
        .unwrap()
        .unwrap();
    drop(founding);
    let db = SystemDb::open(&dir.file()).unwrap();
    assert_eq!(db.close_all(&mark(&dir)), Ok(0));
    assert!(db.invite(&[7; 32], NOW).unwrap().is_none());
    drop(db);

    let founding = Founding::open(&dir.file()).unwrap();
    assert_eq!(founding.remove_owner(NOW), Ok(Ok(OwnerRemoved::Unused)));
    assert_eq!(all(&founding.0), Vec::<Vec<Value>>::new());
}

#[test]
fn only_a_plain_file_is_a_mark() {
    let dir = Dir::new();
    let _db = dir.with_devices();
    let closing = dir.0.join("closing");
    let found = |at: &Path| SystemAfterRestore::found(at).map(|mark| mark.is_some());
    assert!(!found(&dir.0).unwrap());

    fs::create_dir(&closing).unwrap();
    assert!(found(&dir.0).is_err());
    fs::remove_dir(&closing).unwrap();
    // A link to a plain file, and a dangling one.
    for target in [dir.file(), dir.0.join("nothing")] {
        symlink(target, &closing).unwrap();
        assert!(found(&dir.0).is_err());
        fs::remove_file(&closing).unwrap();
    }
    // A directory that is a file cannot be looked into: that is not "no mark".
    assert!(found(&dir.file()).is_err());

    fs::write(&closing, "").unwrap();
    let mark = SystemAfterRestore::found(&dir.0).unwrap().unwrap();
    assert!(closing.is_file());
    fs::remove_file(&closing).unwrap();
    assert!(mark.finish().is_err());
}

/// Tells a child where to work and at which step to stop, as `<step>:<directory>`.
const CHILD: &str = "SYSTEM_CLOSE";
const TEST: &str =
    "system::tests::close::a_kill_at_any_step_of_a_closing_keeps_the_mark_and_the_next_one_ends_it";

/// What `vault-core` does at its start.
fn close(dir: &Path, db: &SystemDb, step: &mut dyn FnMut()) {
    let mark = SystemAfterRestore::found(dir).unwrap().unwrap();
    db.close_all_in_steps(step).unwrap();
    mark.finish().unwrap();
}

#[test]
fn a_kill_at_any_step_of_a_closing_keeps_the_mark_and_the_next_one_ends_it() {
    if let Ok(task) = std::env::var(CHILD) {
        let (step, dir) = task.split_once(':').unwrap();
        let mut left: usize = step.parse().unwrap();
        let dir = PathBuf::from(dir);
        let db = SystemDb::open(&dir.join("system.db")).unwrap();
        return close(&dir, &db, &mut || {
            if left == 0 {
                std::process::abort();
            }
            left -= 1;
        });
    }
    // In the transaction, after the devices, after the invites, after the commit; the last child ends.
    for step in 0..5 {
        let dir = Dir::new();
        let db = before(&dir);
        let old = all(&db);
        drop(db);
        fs::write(dir.0.join("closing"), "").unwrap();
        let child = Command::new(std::env::current_exe().unwrap())
            .args([TEST, "--exact", "--nocapture"])
            .env(CHILD, format!("{step}:{}", dir.0.to_str().unwrap()))
            .output()
            .unwrap();
        if step == 4 {
            assert!(child.status.success(), "{child:?}");
            assert!(String::from_utf8_lossy(&child.stdout).contains("1 passed"));
            assert!(!dir.0.join("closing").exists());
            assert_closed(&SystemDb::open(&dir.file()).unwrap());
            continue;
        }
        assert_eq!(child.status.signal(), Some(6), "{child:?}");
        assert!(dir.0.join("closing").is_file(), "step {step}");
        let db = SystemDb::open(&dir.file()).unwrap();
        // Both writes or neither.
        if step < 3 {
            assert_eq!(all(&db), old, "step {step}");
        } else {
            assert_closed(&db);
        }
        close(&dir.0, &db, &mut || {});
        assert_closed(&db);
        assert!(!dir.0.join("closing").exists(), "step {step}");
    }
}
