//! Waits, open logins, and what happens while the tokens of a login are being stored.

use super::client::*;
use super::*;

impl Vault {
    /// Holds every call that writes until the guard is dropped, as a slow disk would.
    pub(super) fn slow_disk(&self) -> tokio::sync::MutexGuard<'_, AuthDb> {
        self.answers.writer.blocking_lock()
    }

    /// Until this many calls wait for the writer. Each has a share in it, and it takes them in the order of their coming.
    pub(super) fn until_waiting(&self, calls: usize) {
        until("the calls that write", || {
            Arc::strong_count(&self.answers.writer) == 1 + calls
        });
    }

    fn until_storing(&self, device: DeviceId) {
        until("the finish of the login", || {
            self.answers.guesses.blocking_lock().is_storing(device)
        });
    }
}

#[test]
fn a_device_waits_longer_after_each_start_and_no_other_device_does() {
    let place = Place::new();
    let vault = place.serve();
    let mut core = vault.connect();
    for wait in [1, 2, 4, 8] {
        assert!(matches!(core.guess(PHONE), Got::LoginAnswer(_)));
        assert_eq!(core.guess(PHONE), Got::Wait(wait));
        vault.wait(u64::from(wait) - 1);
        assert_eq!(core.guess(PHONE), Got::Wait(1));
        vault.wait(1);
    }
    assert_eq!(vault.counted("refused_waits"), 8);
    // Of the same account.
    assert!(matches!(core.guess(LAPTOP), Got::LoginAnswer(_)));
    assert_eq!(core.guess(NOBODY), NOT_KNOWN);
}

/// SCR-064, test 8a.
#[test]
fn a_password_start_counts_for_the_device_of_its_token() {
    let place = Place::new();
    let vault = place.serve();
    let mut core = vault.connect();
    let pair = core.log_in(PHONE, NOW);
    let upload = core.begin_change(&pair.access, NEW_PASSWORD, NOW);
    let again = password_start(&pair.access, Change::<Cheap>::new(b"x").request, NOW);
    assert_eq!(core.ask(&again), Got::Wait(1));
    let finish = password_finish_question(&pair.access, &upload, NOW);
    assert_eq!(core.ask(&finish), Got::Done);
    // The finish has not set the count back.
    assert_eq!(core.guess(PHONE), Got::Wait(1));
    assert!(matches!(core.guess(LAPTOP), Got::LoginAnswer(_)));
}

#[test]
fn a_login_that_succeeds_sets_the_count_of_its_own_device_back() {
    let place = Place::new();
    let vault = place.serve();
    let mut core = vault.connect();
    core.guess(PHONE);
    core.guess(LAPTOP);
    vault.wait(1);
    core.guess(LAPTOP);
    core.log_in(PHONE, NOW);
    assert!(matches!(core.guess(PHONE), Got::LoginAnswer(_)));
    assert_eq!(core.guess(LAPTOP), Got::Wait(2));
}

/// SCR-064, test 7d. Every time in a frame is the wall clock of `vault-core`.
#[test]
fn a_jump_of_the_wall_clock_changes_no_wait_and_no_open_login() {
    let place = Place::new();
    let vault = place.serve();
    let mut core = vault.connect();
    let laptop = core.log_in(LAPTOP, NOW);
    core.guess(PHONE);
    vault.wait(1);
    let ke3 = core.begin::<Cheap>(PHONE, PASSWORD);
    for now in [NOW + 3_600, NOW - 3_600, NOW + 3_600] {
        core.find_access(&laptop.access, now);
        core.find_refresh(LAPTOP, &laptop.refresh, now);
        assert_eq!(core.guess(PHONE), Got::Wait(2));
    }
    let finish = login_finish(PHONE, &ke3, NOW - 3_600);
    assert!(matches!(core.ask(&finish), Got::Pair(_)));
}

#[test]
fn an_open_login_ends_after_its_time_or_with_its_first_finish() {
    let place = Place::new();
    let vault = place.serve();
    let mut core = vault.connect();
    let ke3 = core.begin::<Cheap>(PHONE, PASSWORD);
    vault.wait(OPEN_SECONDS + 1);
    assert_eq!(core.ask(&login_finish(PHONE, &ke3, NOW)), LOGIN_FAILED);

    let ke3 = core.begin::<Cheap>(PHONE, PASSWORD);
    vault.wait(OPEN_SECONDS);
    assert_eq!(core.ask(&login_finish(LAPTOP, &ke3, NOW)), LOGIN_FAILED);
    let finish = login_finish(PHONE, &ke3, NOW);
    assert!(matches!(core.ask(&finish), Got::Pair(_)));
    assert_eq!(core.ask(&finish), LOGIN_FAILED);

    let mut wrong = core.begin::<Cheap>(LAPTOP, PASSWORD);
    let right = wrong;
    wrong[0] ^= 1;
    assert_eq!(core.ask(&login_finish(LAPTOP, &wrong, NOW)), LOGIN_FAILED);
    assert_eq!(core.ask(&login_finish(LAPTOP, &right, NOW)), LOGIN_FAILED);
}

/// SCR-064, test 8.
#[test]
fn a_login_that_a_password_change_crosses_gets_no_tokens_and_sets_no_count_back() {
    let place = Place::new();
    let vault = place.serve();
    let mut core = vault.connect();
    let laptop = core.log_in(LAPTOP, NOW);
    let upload = core.begin_change(&laptop.access, NEW_PASSWORD, NOW);
    let ke3 = core.begin::<Cheap>(PHONE, PASSWORD);
    let change = password_finish_question(&laptop.access, &upload, NOW);
    assert_eq!(core.ask(&change), Got::Done);
    assert_eq!(core.ask(&login_finish(PHONE, &ke3, NOW)), LOGIN_FAILED);
    assert_eq!(core.guess(PHONE), Got::Wait(1));
}

/// The gap that [`crate::guesses`] describes, with a login start and with a password start in it.
#[test]
fn a_guess_while_the_tokens_are_stored_is_not_forgotten() {
    for with_a_password in [false, true] {
        let place = Place::new();
        let vault = place.serve();
        let (mut one, mut two) = (vault.connect(), vault.connect());
        let old = one.log_in(PHONE, NOW);
        let ke3 = one.begin::<Cheap>(PHONE, PASSWORD);
        vault.wait(1);

        let disk = vault.slow_disk();
        one.send(&login_finish(PHONE, &ke3, NOW));
        vault.until_storing(PHONE);
        if with_a_password {
            two.begin_change(&old.access, WRONG_PASSWORD, NOW);
        } else {
            assert!(matches!(two.guess(PHONE), Got::LoginAnswer(_)));
        }
        drop(disk);

        // The login is a good one all the same.
        one.hear().pair();
        assert_eq!(two.guess(PHONE), Got::Wait(2));
        // Once the wait is over a login sets the count back as ever.
        vault.wait(2);
        one.log_in(PHONE, NOW);
        assert!(matches!(two.guess(PHONE), Got::LoginAnswer(_)));
    }
}

/// A start that was refused was no guess.
#[test]
fn a_start_that_must_wait_while_the_tokens_are_stored_changes_nothing() {
    let place = Place::new();
    let vault = place.serve();
    let (mut one, mut two) = (vault.connect(), vault.connect());
    let ke3 = one.begin::<Cheap>(PHONE, PASSWORD);
    let disk = vault.slow_disk();
    one.send(&login_finish(PHONE, &ke3, NOW));
    vault.until_storing(PHONE);
    assert_eq!(two.guess(PHONE), Got::Wait(1));
    // Nor does one of another device.
    assert!(matches!(two.guess(LAPTOP), Got::LoginAnswer(_)));
    drop(disk);
    one.hear().pair();
    assert!(matches!(two.guess(PHONE), Got::LoginAnswer(_)));
}

/// Login A, then a guess B of the same device, whose finish waits behind A and then fails, because the password was
/// changed in between. A must not set the count back in the name of B.
#[test]
fn a_login_does_not_set_the_count_back_for_a_later_one() {
    let place = Place::new();
    let vault = place.serve();
    let mut cores = [(); 4].map(|()| vault.connect());
    let [a, b, change, core] = &mut cores;
    let laptop = core.log_in(LAPTOP, NOW);
    let upload = core.begin_change(&laptop.access, NEW_PASSWORD, NOW);
    let ke3 = a.begin::<Cheap>(PHONE, PASSWORD);
    vault.wait(1);

    let disk = vault.slow_disk();
    a.send(&login_finish(PHONE, &ke3, NOW));
    vault.until_waiting(1);
    change.send(&password_finish_question(&laptop.access, &upload, NOW));
    vault.until_waiting(2);
    let ke3 = b.begin::<Cheap>(PHONE, PASSWORD);
    assert!(!vault.answers.guesses.blocking_lock().is_storing(PHONE));
    b.send(&login_finish(PHONE, &ke3, NOW));
    vault.until_waiting(3);
    drop(disk);

    a.hear().pair();
    assert_eq!(change.hear(), Got::Done);
    assert_eq!(b.hear(), LOGIN_FAILED);
    assert_eq!(core.guess(PHONE), Got::Wait(2));
}

/// Ruling 2: the lock on the open logins is free while a login waits for the disk.
#[test]
fn a_slow_disk_holds_up_no_other_login_start_and_no_reading_question() {
    let place = Place::new();
    let vault = place.serve();
    let (mut one, mut two) = (vault.connect(), vault.connect());
    let laptop = two.log_in(LAPTOP, NOW);
    let ke3 = one.begin::<Cheap>(PHONE, PASSWORD);
    let disk = vault.slow_disk();
    one.send(&login_finish(PHONE, &ke3, NOW));
    vault.until_storing(PHONE);
    assert!(matches!(two.guess(STRANGER), Got::LoginAnswer(_)));
    let request = Change::<Cheap>::new(b"x").request;
    let answer = two.ask(&password_start(&laptop.access, request, NOW));
    assert!(matches!(answer, Got::PasswordAnswer(_)));
    assert!(matches!(
        two.find_access(&laptop.access, NOW),
        Got::Access { .. }
    ));
    assert_eq!(two.find_refresh(LAPTOP, &laptop.refresh, NOW), Got::Done);
    assert!(matches!(two.find_device(PHONE), Got::Device { .. }));
    drop(disk);
    one.hear().pair();
}
