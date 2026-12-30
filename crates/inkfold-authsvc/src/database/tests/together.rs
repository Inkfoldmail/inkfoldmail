//! Two threads with a connection of their own each, at the same moment.

use std::sync::Barrier;
use std::thread;

use super::client::{NEW_PASSWORD, PASSWORD, Vault, first_record};
use super::*;

const ROUNDS: usize = 100;

fn at_once<A: Send, B: Send>(
    dir: &Dir,
    one: impl FnOnce(&mut AuthDb) -> A + Send,
    two: impl FnOnce(&mut AuthDb) -> B + Send,
) -> (A, B) {
    let (mut first, mut second) = (dir.open(), dir.open());
    let start = Barrier::new(2);
    thread::scope(|scope| {
        let one = scope.spawn(|| {
            start.wait();
            one(&mut first)
        });
        start.wait();
        let two = two(&mut second);
        (one.join().unwrap(), two)
    })
}

fn is_live(db: &AuthDb, pair: &Pair) -> bool {
    let judgment = db.find_refresh(PHONE, &hash(&pair.refresh_token), NOW);
    assert_ne!(judgment, Ok(Judgment::Reused));
    judgment == Ok(Judgment::Live)
}

#[test]
fn inv_4_two_refreshes_with_one_token_leave_one_live_pair() {
    let (dir, mut db) = new_database();
    for _ in 0..ROUNDS {
        let first = tokens_without_login(&mut db, PHONE, NOW).unwrap();
        let sent = hash(&first.refresh_token);
        let refresh = |db: &mut AuthDb| pair(db.refresh(PHONE, &sent, NOW));
        let (one, two) = at_once(&dir, refresh, refresh);
        assert_ne!(is_live(&db, &one), is_live(&db, &two));
        assert!(is_live(&db, &first));
        assert_eq!(count(&db.conn, "refresh_token"), 2);
    }
}

#[test]
fn a_refresh_against_a_login_leaves_the_login_only() {
    let (dir, mut db) = new_database();
    let mut lost = 0;
    for _ in 0..ROUNDS {
        let first = tokens_without_login(&mut db, PHONE, NOW).unwrap();
        let sent = hash(&first.refresh_token);
        let (answer, login) = at_once(
            &dir,
            |db| db.refresh(PHONE, &sent, NOW).unwrap(),
            |db| tokens_without_login(db, PHONE, NOW).unwrap(),
        );
        match answer {
            RefreshAnswer::Pair(pair) => assert!(!is_live(&db, &pair)),
            other => {
                assert_eq!(name(&other), "unknown");
                lost += 1;
            }
        }
        assert!(is_live(&db, &login) && !is_live(&db, &first));
        assert_eq!(count(&db.conn, "refresh_token"), 1);
        assert_eq!(count(&db.conn, "access_token"), 1);
    }
    println!("the login came first in {lost} of {ROUNDS} rounds");
}

#[test]
fn a_refresh_against_a_logout_leaves_nothing() {
    let (dir, mut db) = new_database();
    for _ in 0..ROUNDS {
        let first = tokens_without_login(&mut db, PHONE, NOW).unwrap();
        let sent = hash(&first.refresh_token);
        let access = hash(&first.access_token);
        let (answer, ended) = at_once(
            &dir,
            |db| db.refresh(PHONE, &sent, NOW).unwrap(),
            |db| db.log_out(&access, NOW),
        );
        assert!(["pair", "unknown"].contains(&name(&answer)));
        assert_eq!(ended, Ok(Ok(())));
        assert_eq!(count(&db.conn, "refresh_token"), 0);
        assert_eq!(count(&db.conn, "access_token"), 0);
    }
}

/// refresh(R1) again while the pair that the first copy made is used for the first time.
#[test]
fn inv_4_a_refresh_against_a_first_use_revokes_nobody() {
    let (dir, mut db) = new_database();
    for _ in 0..ROUNDS {
        let first = tokens_without_login(&mut db, PHONE, NOW).unwrap();
        let sent = hash(&first.refresh_token);
        let second = pair(db.refresh(PHONE, &sent, NOW));
        let access = hash(&second.access_token);
        let (answer, used) = at_once(
            &dir,
            |db| db.refresh(PHONE, &sent, NOW).unwrap(),
            |db| db.use_access(&access, NOW).unwrap(),
        );
        match answer {
            // The refresh came first and ended the pair.
            RefreshAnswer::Pair(third) => {
                assert_eq!(used, Err(InvalidToken));
                assert!(is_live(&db, &third) && !is_live(&db, &second));
            }
            other => {
                assert_eq!((name(&other), used), ("late copy", Ok(())));
                assert!(is_live(&db, &second));
            }
        }
    }
}

/// Whoever comes first: no token of the old password counts as one from a login afterwards.
#[test]
fn inv_4_a_login_against_a_password_change_and_two_changes() {
    let (dir, mut db) = new_database();
    let mut vault = Vault::new();
    first_record(&db, &vault);
    let (old, new) = (PASSWORD, NEW_PASSWORD);
    for _ in 0..30 {
        let phone = vault.log_in(&mut db, PHONE, old);
        let login = vault.logged_in(&db, LAPTOP, old);
        let (access, record) = (hash(&phone.access_token), vault.record(new));
        let (tokens, change) = at_once(
            &dir,
            |db| db.login(login, NOW).unwrap(),
            |db| db.change_password(&access, &record, NOW),
        );
        assert_eq!(change, Ok(PasswordChange::Stored));
        if let Some((pair, _)) = tokens {
            let found = db.find_access(&hash(&pair.access_token), NOW);
            assert_eq!(found.unwrap().unwrap().origin, Origin::Refresh);
        }

        let accesses = [PHONE, LAPTOP].map(|device| vault.log_in(&mut db, device, new));
        let [one, two] = accesses.map(|pair| hash(&pair.access_token));
        // Both set the old password again, for the next round.
        let records = [vault.record(old), vault.record(old)];
        let (one, two) = at_once(
            &dir,
            |db| db.change_password(&one, &records[0], NOW).unwrap(),
            |db| db.change_password(&two, &records[1], NOW).unwrap(),
        );
        let stored = [one, two].map(|change| change == PasswordChange::Stored);
        assert_ne!(stored[0], stored[1]);
        let winner = &records[usize::from(stored[1])];
        assert_eq!(**db.record(ACCOUNT).unwrap().unwrap(), *winner.as_bytes());
    }
}

/// SCR-070, decision 7: the first write decides which of two bodies wins, and it wins whole.
#[test]
fn of_two_enrolments_one_wins_whole_and_two_alike_are_both_done() {
    let (dir, mut db) = new_database();
    let vault = Vault::new();
    let account = AccountId([6; 16]);
    let records = [vault.record(PASSWORD), vault.record(NEW_PASSWORD)];
    let enrol = |bodies: [u8; 2]| {
        let [one, two] = bodies.map(|body| {
            let record = &records[usize::from(body)];
            move |db: &mut AuthDb| {
                let key = DeviceKey {
                    account,
                    pubkey: [body; 32],
                };
                db.enrol(DeviceId([0x70 + body; 16]), &key, record, &[body; 32])
            }
        });
        at_once(&dir, one, two)
    };
    for _ in 0..30 {
        let (one, two) = enrol([0, 1]);
        let winner = match (one, two) {
            (Ok(Enrolled::Done), Ok(Enrolled::AlreadyStored)) => 0,
            (Ok(Enrolled::AlreadyStored), Ok(Enrolled::Done)) => 1,
            other => panic!("{other:?}"),
        };
        let stored = db.record(account).unwrap().unwrap();
        assert_eq!(stored[..], records[usize::from(winner)].as_bytes()[..]);
        for body in [0, 1] {
            let found = db.find_recovery(&[body; 32]).unwrap();
            assert_eq!(found.is_some(), body == winner);
            let device = db.find_device(DeviceId([0x70 + body; 16])).unwrap();
            assert_eq!(device.is_some(), body == winner);
        }
        db.forget_accounts_except(&[ACCOUNT, OTHER_ACCOUNT])
            .unwrap();
        let done = Ok(Enrolled::Done);
        assert_eq!(enrol([1, 1]), (done, done));
        db.forget_accounts_except(&[ACCOUNT, OTHER_ACCOUNT])
            .unwrap();
    }
}
