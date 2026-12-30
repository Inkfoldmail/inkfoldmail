//! Task card T22d7: the budget of password tries for each account, over the socket. SCR-103, section 1, has the attacks:
//! `vault-core` is taken over there, and asks what it likes.

use super::*;

/// A device of its own for each number.
fn device(number: u8) -> DeviceId {
    DeviceId(
        [[0xf0; 15].as_slice(), &[number]]
            .concat()
            .try_into()
            .unwrap(),
    )
}

/// Counts the starts that are answered, and stops at the first that is not.
#[derive(Default)]
struct Tries(u32);

impl Tries {
    fn more(&mut self, answer: &Got) -> bool {
        match answer {
            Got::LoginAnswer(_) | Got::PasswordAnswer(_) => self.0 += 1,
            Got::Wait(_) => return false,
            other => panic!("{other:?}"),
        }
        true
    }

    /// The whole of a login. False if its start is refused.
    fn log_in(&mut self, core: &mut Core, device: DeviceId, password: &[u8]) -> bool {
        let login = Login::<Cheap>::new(password);
        let answer = core.ask(&login_start(device, &login.ke1));
        if !self.more(&answer) {
            return false;
        }
        let Got::LoginAnswer(ke2) = answer else {
            panic!("{answer:?}")
        };
        let ke3 = login.ke3(&ke2).expect("the known password");
        core.ask(&login_finish(device, &ke3, NOW)).pair();
        true
    }
}

/// Path (a): a recovery with a new device after each start.
#[test]
fn a_recovery_after_each_start_gives_22_tries() {
    let place = Place::new();
    place.serve().connect().enrol_newcomer();
    let vault = place.serve();
    let mut core = vault.connect();
    let mut tries = Tries::default();
    for number in 0..=u8::MAX {
        let change = Change::<Cheap>::new(b"guess");
        let answer = core.ask(&start(NEWCOMER, false, change.request));
        if !tries.more(&answer) {
            break;
        }
        let Got::PasswordAnswer(response) = answer else {
            panic!("{answer:?}")
        };
        let upload = change.upload(&response);
        let question = recover(NEWCOMER, device(number), &upload, [number; 32]);
        assert_eq!(core.ask(&question), Got::Done);
    }
    assert_eq!(tries.0, 22);
    assert_eq!(core.register_guess(NEWCOMER, false), Got::Wait(450));
}

/// Path (b): a new device for each guess.
#[test]
fn a_new_device_for_each_guess_gives_22_tries() {
    let place = Place::new();
    let vault = place.serve();
    let mut core = vault.connect();
    let mut tries = Tries::default();
    for number in 0..=u8::MAX {
        let question = add_device(ACCOUNT, device(number), KEY);
        assert_eq!(core.ask(&question), Got::Done);
        if !tries.more(&core.guess(device(number))) {
            break;
        }
    }
    assert_eq!(tries.0, 22);
    assert_eq!(core.guess(PHONE), Got::Wait(450));
}

/// Path (c): a known password, stored by a recovery or by a password change with a token of the member, and a login with
/// it after each guess.
#[test]
fn a_login_with_a_known_password_after_each_guess_gives_22_tries() {
    for by_a_recovery in [true, false] {
        let place = Place::new();
        let token = {
            let vault = place.serve();
            let mut core = vault.connect();
            core.enrol_newcomer();
            core.log_in(FIRST, NOW).access
        };
        let vault = place.serve();
        let mut core = vault.connect();
        let mut tries = Tries::default();
        let change = Change::<Cheap>::new(NEW_PASSWORD);
        let answer = core.ask(&if by_a_recovery {
            start(NEWCOMER, false, change.request)
        } else {
            password_start(&token, change.request, NOW)
        });
        assert!(tries.more(&answer));
        let Got::PasswordAnswer(response) = answer else {
            panic!("{answer:?}")
        };
        let upload = change.upload(&response);
        let known = if by_a_recovery { SECOND } else { FIRST };
        let stored = core.ask(&if by_a_recovery {
            recover(NEWCOMER, known, &upload, BODY)
        } else {
            password_finish_question(&token, &upload, NOW)
        });
        assert_eq!(stored, Got::Done);

        let (mut seconds, mut logins) = (0, 0);
        for _ in 0..=u8::MAX {
            vault.wait(1);
            seconds += 1;
            if !tries.log_in(&mut core, known, NEW_PASSWORD) {
                break;
            }
            logins += 1;
            // The login has ended the wait of the device.
            if !tries.more(&core.guess(known)) {
                break;
            }
        }
        assert_eq!((tries.0, logins), (22, 11));
        // The wait began with the first start, so none of it was given back by a login.
        assert_eq!(
            core.register_guess(NEWCOMER, false),
            Got::Wait(450 - seconds)
        );
    }
}

/// One of each kind of start and two devices. The times in the frames are those of `vault-core`, and jump.
#[test]
fn all_starts_share_one_budget_and_only_the_clock_of_the_process_fills_it() {
    let place = Place::new();
    let vault = place.serve();
    let mut core = vault.connect();
    let laptop = core.log_in(LAPTOP, NOW);
    let phone = core.log_in(PHONE, NOW);
    assert!(matches!(core.guess(PHONE), Got::LoginAnswer(_)));
    core.begin_change(&laptop.access, NEW_PASSWORD, NOW);
    core.has_left(ACCOUNT, false, 18);
    let request = Change::<Cheap>::new(b"x").request;
    for now in [NOW + 800, NOW - DAY, NOW] {
        core.find_access(&phone.access, now);
        let question = password_start(&laptop.access, request, now);
        assert_eq!(core.ask(&question), Got::Wait(450));
        assert_eq!(core.guess(PHONE), Got::Wait(450));
    }
    assert!(matches!(core.guess(STRANGER), Got::LoginAnswer(_)));

    vault.wait(449);
    assert_eq!(core.guess(LAPTOP), Got::Wait(1));
    vault.wait(1);
    core.has_left(ACCOUNT, false, 1);
    vault.wait(9_900);
    core.has_left(ACCOUNT, false, 22);
    vault.wait(10 * 9_900);
    core.has_left(ACCOUNT, false, 22);
}

/// SCR-103: the first day of an account is not the member's first.
#[test]
fn a_start_before_the_enrolment_is_missing_after_it() {
    let place = Place::new();
    let vault = place.serve();
    let mut core = vault.connect();
    for _ in 0..5 {
        core.register_guess(NEWCOMER, true);
    }
    core.enrol_newcomer();
    core.log_in(FIRST, NOW);
    core.has_left(NEWCOMER, false, 15);
}

#[test]
fn a_new_start_of_the_process_fills_every_budget() {
    let place = Place::new();
    for _ in 0..2 {
        let vault = place.serve();
        let mut core = vault.connect();
        core.has_left(ACCOUNT, false, 22);
        core.has_left(OTHER_ACCOUNT, false, 22);
    }
}

/// With as many invented accounts as it takes.
#[test]
fn at_the_ceiling_a_new_account_waits_and_is_counted_apart() {
    let place = Place::new();
    let vault = place.serve();
    let mut core = vault.connect();
    core.register_guess(ACCOUNT, false);
    vault.wait(100);
    let request = Change::<Cheap>::new(b"x").request;
    let began = Instant::now();
    for number in 1..4_096_u128 {
        let answer = core.ask(&start(AccountId(number.to_be_bytes()), true, request));
        assert!(matches!(answer, Got::PasswordAnswer(_)), "{number}");
    }
    println!("4,095 starts for invented accounts: {:?}", began.elapsed());
    assert_eq!(core.register_guess(NEWCOMER, true), Got::Wait(350));
    assert_eq!(core.guess(STRANGER), Got::Wait(350));
    assert_eq!(vault.counted("refused_full"), 2);
    assert_eq!(vault.counted("refused_waits"), 0);
    // An account with an entry is served as before, and its wait is counted as ever.
    for _ in 0..21 {
        let answer = core.register_guess(ACCOUNT, false);
        assert!(matches!(answer, Got::PasswordAnswer(_)));
    }
    assert_eq!(core.register_guess(ACCOUNT, false), Got::Wait(350));
    assert_eq!(vault.counted("refused_full"), 2);
    assert_eq!(vault.counted("refused_waits"), 1);
    // All the others go at once.
    vault.wait(450);
    let answer = core.register_guess(NEWCOMER, true);
    assert!(matches!(answer, Got::PasswordAnswer(_)));
    assert_eq!(vault.counted("refused_full"), 2);
}

/// The finish of a login whose tokens cannot be stored leaves its number behind.
#[test]
fn nothing_is_kept_for_a_device_9900_s_after_its_last_start() {
    let place = Place::new();
    let vault = place.serve();
    let mut core = vault.connect();
    let ke3 = core.begin::<Cheap>(PHONE, PASSWORD);
    place.sql("ALTER TABLE access_token RENAME TO gone");
    assert_eq!(core.ask(&login_finish(PHONE, &ke3, NOW)), FAILED);
    let kept = || vault.answers.guesses.blocking_lock().is_storing(PHONE);
    // Any start looks for what is old, also one that is refused.
    for question in [
        login_start(LAPTOP, &Login::<Cheap>::new(PASSWORD).ke1),
        start(OTHER_ACCOUNT, false, [1; 32]),
        login_finish(LAPTOP, &ke3, NOW),
    ] {
        assert!(kept());
        vault.wait(9_899);
        core.ask(&question);
        assert!(kept());
        vault.wait(1);
        core.ask(&question);
        assert!(!kept());

        let ke3 = core.begin::<Cheap>(PHONE, PASSWORD);
        assert_eq!(core.ask(&login_finish(PHONE, &ke3, NOW)), FAILED);
    }
}
