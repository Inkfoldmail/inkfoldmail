//! Each question of SCR-064 and each answer that its table lists for it, but for the waits and the open logins.

use super::client::*;
use super::*;

#[test]
fn a_login_and_a_refresh_with_the_real_password_function() {
    let place = Place::new();
    let record = record::<Real>(&place.setup(), ACCOUNT, PASSWORD);
    place.store_record(ACCOUNT, &record);
    let vault = place.serve();
    let mut core = vault.connect();

    let first = core.log_in_with::<Real>(PHONE, PASSWORD, NOW);
    assert_eq!(first.expires_in, 900);
    let second = core.refresh(PHONE, &first.refresh, NOW + 1).pair();
    assert_eq!(second.expires_in, 900);
    let all = [first.access, first.refresh, second.access, second.refresh];
    for (at, token) in all.iter().enumerate() {
        assert_eq!(token.len(), 43);
        assert!(!all[..at].contains(token));
    }
}

#[test]
fn a_device_is_found_with_its_account_and_key() {
    let place = Place::new();
    let vault = place.serve();
    let mut core = vault.connect();
    for (device, account) in [(PHONE, ACCOUNT), (STRANGER, OTHER_ACCOUNT)] {
        let found = Got::Device {
            account: account.0,
            pubkey: KEY,
        };
        assert_eq!(core.find_device(device), found);
    }
    assert_eq!(core.find_device(NOBODY), NOT_KNOWN);
}

#[test]
fn an_access_token_is_found_with_what_it_may_do() {
    let place = Place::new();
    let vault = place.serve();
    let mut core = vault.connect();
    let found = |from_login, first_use, expires| Got::Access {
        account: ACCOUNT.0,
        device: PHONE.0,
        jkt: JKT.into(),
        expires,
        from_login,
        first_use,
    };
    let first = core.log_in(PHONE, NOW);
    let end = NOW + 900;
    assert_eq!(
        core.find_access(&first.access, NOW),
        found(true, false, end)
    );
    assert_eq!(
        core.find_access(&first.access, end - 1),
        found(true, false, end)
    );
    assert_eq!(core.find_access(&first.access, end), NOT_KNOWN);
    assert_eq!(core.find_access(&first.refresh, NOW), NOT_KNOWN);

    let second = core.refresh(PHONE, &first.refresh, NOW + 10).pair();
    let end = end + 10;
    // Looking is no use, however often.
    for _ in 0..2 {
        let answer = core.find_access(&second.access, NOW + 10);
        assert_eq!(answer, found(false, true, end));
    }
    assert_eq!(core.uses(&second.access, NOW + 10), Got::Done);
    let answer = core.find_access(&second.access, NOW + 10);
    assert_eq!(answer, found(false, false, end));
    assert_eq!(core.uses("nothing", NOW), NOT_KNOWN);
}

/// SCR-064, test 7: the time is the one in the frame, whatever the clocks of this process say.
#[test]
fn a_spent_refresh_token_is_a_late_copy_for_120_s_and_then_a_theft() {
    let place = Place::new();
    let vault = place.serve();
    let mut core = vault.connect();
    let first = core.log_in(PHONE, NOW);
    assert_eq!(core.find_refresh(PHONE, &first.refresh, NOW), Got::Done);
    let second = core.refresh(PHONE, &first.refresh, NOW).pair();
    assert_eq!(core.uses(&second.access, NOW), Got::Done);

    for (now, answer) in [(NOW + 120, SPENT), (NOW + 121, REUSED)] {
        assert_eq!(core.find_refresh(PHONE, &first.refresh, now), answer);
        assert_eq!(core.refresh(PHONE, &first.refresh, now), answer);
    }
    // Only the refreshes count, each once.
    assert_eq!(vault.counted("late_copies"), 1);
    assert_eq!(vault.counted("reused_tokens"), 1);
    // A verdict and not a deed.
    let answer = core.refresh(PHONE, &second.refresh, NOW + 121);
    assert!(matches!(answer, Got::Pair(_)));
}

#[test]
fn a_refresh_token_of_another_device_or_of_nobody_is_not_known() {
    let place = Place::new();
    let vault = place.serve();
    let mut core = vault.connect();
    let pair = core.log_in(PHONE, NOW);
    for (device, token) in [
        (LAPTOP, &pair.refresh),
        (STRANGER, &pair.refresh),
        (NOBODY, &pair.refresh),
        (PHONE, &pair.access),
    ] {
        assert_eq!(core.find_refresh(device, token, NOW), NOT_KNOWN);
        assert_eq!(core.refresh(device, token, NOW), NOT_KNOWN);
    }
    let end = NOW + 30 * DAY;
    assert_eq!(core.find_refresh(PHONE, &pair.refresh, end), NOT_KNOWN);
    assert_eq!(core.find_refresh(PHONE, &pair.refresh, end - 1), Got::Done);
}

#[test]
fn a_refresh_above_the_limit_waits_until_a_token_ends() {
    let place = Place::new();
    let rules = Rules {
        max_access: 2,
        ..RULES
    };
    let vault = place.serve_with(rules, place.settings());
    let mut core = vault.connect();
    let first = core.log_in(PHONE, NOW);
    let second = core.refresh(PHONE, &first.refresh, NOW + 100).pair();
    let answer = core.refresh(PHONE, &second.refresh, NOW + 100);
    assert_eq!(answer, Got::Wait(800));
    assert_eq!(vault.counted("refused_waits"), 1);
}

#[test]
fn a_logout_ends_every_token_of_its_device_and_of_no_other() {
    let place = Place::new();
    let vault = place.serve();
    let mut core = vault.connect();
    let phone = core.log_in(PHONE, NOW);
    let laptop = core.log_in(LAPTOP, NOW);
    assert_eq!(core.log_out(&phone.access, NOW), Got::Done);
    assert_eq!(core.log_out(&phone.access, NOW), NOT_KNOWN);
    assert_eq!(core.find_access(&phone.access, NOW), NOT_KNOWN);
    assert_eq!(core.refresh(PHONE, &phone.refresh, NOW), NOT_KNOWN);
    assert_eq!(core.uses(&laptop.access, NOW), Got::Done);
}

#[test]
fn a_new_password_ends_the_old_one_and_the_origin_of_every_token() {
    let place = Place::new();
    let vault = place.serve();
    let mut core = vault.connect();
    let phone = core.log_in(PHONE, NOW);
    let laptop = core.log_in(LAPTOP, NOW);

    let upload = core.begin_change(&phone.access, NEW_PASSWORD, NOW);
    let finish = password_finish_question(&phone.access, &upload, NOW);
    assert_eq!(core.ask(&finish), Got::Done);
    // A second one is refused, also with the token of another device.
    assert_eq!(core.ask(&finish), NOT_FROM_LOGIN);
    let request = Change::<Cheap>::new(PASSWORD).request;
    for token in [&phone.access, &laptop.access] {
        assert_eq!(
            core.ask(&password_start(token, request, NOW)),
            NOT_FROM_LOGIN
        );
        assert_eq!(core.uses(token, NOW), Got::Done);
    }

    let login = Login::<Cheap>::new(PASSWORD);
    let Got::LoginAnswer(ke2) = core.ask(&login_start(LAPTOP, &login.ke1)) else {
        panic!("no KE2")
    };
    assert!(login.ke3(&ke2).is_none());
    vault.wait(1);
    core.log_in_with::<Cheap>(LAPTOP, NEW_PASSWORD, NOW);
}

#[test]
fn a_password_change_needs_a_token_that_is_alive() {
    let place = Place::new();
    let vault = place.serve();
    let mut core = vault.connect();
    let pair = core.log_in(PHONE, NOW);
    let change = Change::<Cheap>::new(NEW_PASSWORD);
    let start = |now| password_start(&pair.access, change.request, now);
    assert_eq!(core.ask(&start(NOW + 900)), NOT_KNOWN);
    let upload = core.begin_change(&pair.access, NEW_PASSWORD, NOW + 899);
    let finish = |now| password_finish_question(&pair.access, &upload, now);
    assert_eq!(core.ask(&finish(NOW + 900)), NOT_KNOWN);
    assert_eq!(core.ask(&finish(NOW + 899)), Got::Done);
}

/// The dummy record of the library stands in, so that the client cannot tell.
#[test]
fn a_missing_and_a_damaged_record_look_like_a_wrong_password() {
    let place = Place::new();
    let vault = place.serve();
    let mut core = vault.connect();
    for (counted, change) in [
        "DELETE FROM credential",
        // Since card T30c, 192 zero bytes are a closed record and read as none.
        "INSERT INTO credential VALUES(x'a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1', unhex(replace(hex(zeroblob(192)), '0', 'F')))",
    ]
    .into_iter()
    .enumerate()
    {
        place.sql(change);
        let login = Login::<Cheap>::new(PASSWORD);
        let Got::LoginAnswer(ke2) = core.ask(&login_start(PHONE, &login.ke1)) else {
            panic!("no KE2")
        };
        assert!(login.ke3(&ke2).is_none());
        assert_eq!(vault.counted("damaged_records"), counted as u64);
        let finish = login_finish(PHONE, &[7; 64], NOW);
        assert_eq!(core.ask(&finish), LOGIN_FAILED);
        vault.wait(900);
    }
}

#[test]
fn a_malformed_message_is_refused_and_is_no_guess() {
    let place = Place::new();
    let vault = place.serve();
    let mut core = vault.connect();
    let pair = core.log_in(PHONE, NOW);
    // No point of the curve has only ones.
    for _ in 0..3 {
        assert_eq!(core.ask(&login_start(PHONE, &[0xff; 96])), MALFORMED);
        let start = password_start(&pair.access, [0xff; 32], NOW);
        assert_eq!(core.ask(&start), MALFORMED);
        let finish = password_finish_question(&pair.access, &[0xff; 192], NOW);
        assert_eq!(core.ask(&finish), MALFORMED);
    }
    core.log_in(PHONE, NOW);
}

/// SCR-064, test 7c. `2^63 − 1` is the last time that the database holds.
#[test]
fn a_time_near_its_end_is_a_failure_of_ours_and_no_panic() {
    let place = Place::new();
    let vault = place.serve();
    let mut core = vault.connect();
    let last = i64::MAX.cast_unsigned();
    let pair = core.log_in(PHONE, NOW);
    let upload = core.begin_change(&pair.access, NEW_PASSWORD, NOW);
    let request = Change::<Cheap>::new(PASSWORD).request;
    let ask_all = |core: &mut Core, now| {
        [
            core.find_access(&pair.access, now),
            core.find_refresh(PHONE, &pair.refresh, now),
            core.uses(&pair.access, now),
            core.refresh(PHONE, &pair.refresh, now),
            core.log_out(&pair.access, now),
            core.ask(&password_start(&pair.access, request, now)),
            core.ask(&password_finish_question(&pair.access, &upload, now)),
        ]
    };
    for now in [last + 1, u64::MAX - 1, u64::MAX] {
        assert_eq!(ask_all(&mut core, now), [const { FAILED }; 7]);
    }
    // The time itself fits, and every token has ended by then.
    assert_eq!(ask_all(&mut core, last), [const { NOT_KNOWN }; 7]);

    // The sums of the new tokens do not fit, so nothing is stored.
    vault.wait(1);
    for now in [last - 30 * DAY + 1, last, u64::MAX] {
        let ke3 = core.begin::<Cheap>(LAPTOP, PASSWORD);
        assert_eq!(core.ask(&login_finish(LAPTOP, &ke3, now)), FAILED);
        vault.wait(900);
    }
    // The first use at `last` has deleted the one of the phone.
    assert_eq!(place.count("access_token"), 0);
    let late = core.log_in(LAPTOP, last - 30 * DAY);
    let later = last - 30 * DAY + 1;
    assert_eq!(core.refresh(LAPTOP, &late.refresh, later), FAILED);
    let good = core.refresh(LAPTOP, &late.refresh, later - 1);
    assert!(matches!(good, Got::Pair(_)));
}

#[test]
fn a_failure_of_the_database_is_code_9_and_the_next_question_is_served() {
    let place = Place::new();
    let vault = place.serve();
    let mut core = vault.connect();
    let pair = core.log_in(PHONE, NOW);
    let ke3 = core.begin::<Cheap>(LAPTOP, PASSWORD);
    place.sql("ALTER TABLE access_token RENAME TO gone");
    assert_eq!(core.find_access(&pair.access, NOW), FAILED);
    assert_eq!(core.refresh(PHONE, &pair.refresh, NOW), FAILED);
    assert_eq!(core.ask(&login_finish(LAPTOP, &ke3, NOW)), FAILED);
    assert_ne!(core.find_device(PHONE), FAILED);
    // A login that stored nothing sets no count back.
    assert_eq!(core.guess(LAPTOP), Got::Wait(1));
    place.sql("ALTER TABLE gone RENAME TO access_token");
    assert!(matches!(
        core.refresh(PHONE, &pair.refresh, NOW),
        Got::Pair(_)
    ));
}

#[test]
fn a_life_that_does_not_fit_the_frame_is_code_9() {
    let place = Place::new();
    // The frame takes up to 900. The second number is 1 in 16 bits.
    for access_seconds in [901, 65_537] {
        let rules = Rules {
            access_seconds,
            ..RULES
        };
        let vault = place.serve_with(rules, place.settings());
        let mut core = vault.connect();
        let ke3 = core.begin::<Cheap>(PHONE, PASSWORD);
        assert_eq!(core.ask(&login_finish(PHONE, &ke3, NOW)), FAILED);
    }
}

#[test]
fn a_start_deletes_the_expired_tokens_of_every_device() {
    let place = Place::new();
    {
        let vault = place.serve();
        let mut core = vault.connect();
        core.log_in(PHONE, NOW);
        core.log_in(STRANGER, NOW);
        core.log_in(LAPTOP, NOW + DAY);
    }
    drop(place.serve_at(RULES, place.settings(), NOW + 899));
    assert_eq!(place.count("access_token"), 3);
    drop(place.serve_at(RULES, place.settings(), NOW + 30 * DAY));
    assert_eq!(place.count("access_token"), 0);
    assert_eq!(place.count("refresh_token"), 1);
}

#[test]
fn a_restart_keeps_the_tokens_and_drops_the_open_logins_and_the_waits() {
    let place = Place::new();
    let vault = place.serve();
    let mut core = vault.connect();
    let first = core.log_in(PHONE, NOW);
    let second = core.refresh(PHONE, &first.refresh, NOW).pair();
    let ke3 = core.begin::<Cheap>(LAPTOP, PASSWORD);
    assert_eq!(core.guess(LAPTOP), Got::Wait(1));
    drop(core);
    drop(vault);

    let vault = place.serve();
    let mut core = vault.connect();
    assert_eq!(core.ask(&login_finish(LAPTOP, &ke3, NOW)), LOGIN_FAILED);
    assert!(matches!(core.guess(LAPTOP), Got::LoginAnswer(_)));
    assert_eq!(core.uses(&first.access, NOW), Got::Done);
    // Also that the second pair was not used yet, so the replaced token still works.
    assert!(matches!(
        core.refresh(PHONE, &first.refresh, NOW),
        Got::Pair(_)
    ));
    assert_eq!(core.uses(&second.access, NOW), NOT_KNOWN);
}
