//! Stops a process at every step of every event, and looks at what is left. This proves that a commit is whole
//! and nothing about a power cut: what the process wrote reaches the disk all the same.

use std::os::unix::process::ExitStatusExt;
use std::process::Command;
use std::sync::atomic::AtomicUsize;

use super::client::{NEW_PASSWORD, PASSWORD, Vault, first_record};
use super::*;
use crate::opaque::ServerSetup;

/// Tells a child what to do, at which step to stop and where, as `<event>:<step>:<directory>`.
const CHILD: &str = "AUTHSVC_CRASH";
const TEST: &str = "database::tests::crash::a_crash_at_any_step_leaves_a_whole_event_or_none";
const SIGABRT: i32 = 6;

static STEPS_LEFT: AtomicUsize = AtomicUsize::new(0);

fn stop_in_time() {
    if STEPS_LEFT.fetch_sub(1, Ordering::Relaxed) == 0 {
        std::process::abort();
    }
}

fn child(task: &str) {
    let [event, step, dir] = task.splitn(3, ':').collect::<Vec<_>>()[..] else {
        panic!("{task}")
    };
    let dir = PathBuf::from(dir);
    let read = |name| fs::read_to_string(dir.join(name)).unwrap();
    let mut db = AuthDb::open(&dir.join("auth.db"), RULES, NOW).unwrap();
    let setup = fs::read(dir.join("setup")).unwrap();
    let setup = ServerSetup::from_bytes(&setup.try_into().unwrap()).unwrap();
    let mut vault = Vault::with(setup);
    // OPAQUE comes first: no step of it is stopped.
    let login = vault.logged_in(&db, PHONE, PASSWORD);
    let record = vault.record(NEW_PASSWORD);
    STEPS_LEFT.store(step.parse().unwrap(), Ordering::Relaxed);
    db.step = stop_in_time;
    match event {
        "refresh" => drop(pair(db.refresh(PHONE, &hash(&read("refresh")), NOW))),
        "login" => assert!(db.login(login, NOW).unwrap().is_some()),
        "logout" => assert_eq!(db.log_out(&hash(&read("access")), NOW), Ok(Ok(()))),
        "use" => assert_eq!(db.use_access(&hash(&read("access")), NOW), Ok(Ok(()))),
        "password" => {
            let change = db.change_password(&hash(&read("from-login")), &record, NOW);
            assert_eq!(change, Ok(PasswordChange::Stored));
        }
        _ => panic!("{event}"),
    }
}

/// False if the child came to its end before that step.
fn stopped(event: &str, step: usize, dir: &Dir) -> bool {
    let task = format!("{event}:{step}:{}", dir.0.to_str().unwrap());
    let child = Command::new(std::env::current_exe().unwrap())
        .args([TEST, "--exact", "--nocapture"])
        .env(CHILD, task)
        .output()
        .unwrap();
    if child.status.success() {
        let output = String::from_utf8_lossy(&child.stdout);
        assert!(output.contains("1 passed"), "no test ran: {output}");
        return false;
    }
    assert_eq!(child.status.signal(), Some(SIGABRT), "{child:?}");
    true
}

/// A device with a *spent*, a *replaced* and an unused *newest* token, and another device of the account.
fn before() -> (Dir, AuthDb, [Pair; 3]) {
    let (dir, mut db) = new_database();
    let vault = Vault::new();
    first_record(&db, &vault);
    let first = tokens_without_login(&mut db, PHONE, NOW).unwrap();
    let second = pair(db.refresh(PHONE, &hash(&first.refresh_token), NOW));
    let third = pair(db.refresh(PHONE, &hash(&second.refresh_token), NOW));
    tokens_without_login(&mut db, LAPTOP, NOW).unwrap();
    let write = |name, text: &[u8]| fs::write(dir.0.join(name), text).unwrap();
    write("setup", vault.setup.as_bytes());
    write("refresh", third.refresh_token.as_bytes());
    write("access", third.access_token.as_bytes());
    write("from-login", first.access_token.as_bytes());
    (dir, db, [first, second, third])
}

#[test]
fn a_crash_at_any_step_leaves_a_whole_event_or_none() {
    if let Ok(task) = std::env::var(CHILD) {
        return child(&task);
    }
    for event in ["refresh", "login", "logout", "use", "password"] {
        let mut committed = 0;
        let mut step = 0;
        loop {
            let (dir, db, [first, second, third]) = before();
            let old = content(&db.conn);
            drop(db);
            if !stopped(event, step, &dir) {
                break;
            }
            let mut db = dir.open();
            let is_new = content(&db.conn) != old;
            // Only the step after the commit leaves something, so it is the last.
            assert_eq!(committed, 0, "{event}, step {step}");
            committed += usize::from(is_new);

            let sent = hash(&third.refresh_token);
            let access = hash(&third.access_token);
            match (event, is_new) {
                ("login", true) => {
                    let answer = db.refresh(PHONE, &sent, NOW + 500).unwrap();
                    assert_eq!(name(&answer), "unknown");
                }
                ("logout", true) => {
                    assert_eq!(db.log_out(&access, NOW), Ok(Err(InvalidToken)));
                    assert_eq!(count(&db.conn, "refresh_token"), 1);
                }
                ("password", true) => {
                    let sent = hash(&first.access_token);
                    let found = db.find_access(&sent, NOW).unwrap().unwrap();
                    assert_eq!(found.origin, Origin::Refresh);
                }
                _ => {}
            }
            if !(is_new && ["login", "logout"].contains(&event)) {
                // The client sends the same again, however late: never *reused*.
                let next = pair(db.refresh(PHONE, &sent, NOW + 500));
                assert_eq!(
                    db.use_access(&hash(&next.access_token), NOW + 500),
                    Ok(Ok(()))
                );
                // The token before it is *spent* since the event, or since this refresh.
                let answer = db.refresh(PHONE, &hash(&second.refresh_token), NOW + 500);
                let late = ["reused", "late copy"];
                let spent_before = is_new && ["refresh", "use"].contains(&event);
                assert_eq!(name(&answer.unwrap()), late[usize::from(!spent_before)]);
            }
            step += 1;
        }
        assert_eq!(committed, 1, "{event}");
        // The begin, a write for each table, and the commit at the least.
        assert!(step >= 4, "{event}: {step} steps");
        println!("{event}: stopped at each of {step} steps");
    }
}
