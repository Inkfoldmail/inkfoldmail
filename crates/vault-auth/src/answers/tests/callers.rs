//! Callers that are strangers, slow, silent, rude or gone.

use std::net::Shutdown;

use super::client::*;
use super::*;

/// Long enough for a busy machine to send one question.
const SHORT: Duration = Duration::from_secs(2);

/// The UID of `vault-core`, ruled on 2026-12-29. No test runs under it, so the test is the stranger.
const VAULT_CORE: u32 = 47_201;

/// SCR-059, S5: the UID comes first.
#[test]
fn a_caller_with_another_uid_gets_no_byte_and_changes_nothing() {
    let place = Place::new();
    let pair = place.serve().connect().log_in(PHONE, NOW);
    assert_ne!(place.uid(), VAULT_CORE);
    let settings = Settings {
        uid: VAULT_CORE,
        ..place.settings()
    };
    let vault = place.serve_with(RULES, settings);
    for _ in 0..3 {
        let mut stream = vault.connect().0;
        // It may find the connection closed already.
        stream
            .write_all(&bytes(&CoreToAuth::LogOut(access(&pair.access, NOW))))
            .ok();
        let mut heard = Vec::new();
        stream.read_to_end(&mut heard).ok();
        assert!(heard.is_empty(), "{heard:?}");
    }
    drop(vault);
    let vault = place.serve();
    assert_eq!(vault.connect().uses(&pair.access, NOW), Got::Done);
}

#[test]
fn a_connection_above_the_limit_is_closed_and_the_others_go_on() {
    let place = Place::new();
    let settings = Settings {
        connections: 2,
        ..place.settings()
    };
    let vault = place.serve_with(RULES, settings);
    let (mut one, mut two) = (vault.connect(), vault.connect());
    for core in [&mut one, &mut two] {
        assert!(matches!(core.find_device(PHONE), Got::Device { .. }));
    }
    assert_eq!(vault.connect().hear(), Got::Closed);
    assert!(matches!(one.find_device(PHONE), Got::Device { .. }));
    drop(one);
    // Its place is free again.
    until("a free place", || {
        let mut core = vault.connect();
        core.0
            .write_all(&bytes(&CoreToAuth::FindDevice(Uuid(PHONE.0))))
            .is_ok()
            && core.hear() != Got::Closed
    });
    assert!(matches!(two.find_device(PHONE), Got::Device { .. }));
}

#[test]
fn a_silent_and_a_slow_caller_are_closed_at_their_deadlines() {
    let settings = Place::new().settings();
    let question = bytes(&CoreToAuth::FindDevice(Uuid(PHONE.0)));
    let closes_after = |settings, sent: &[u8]| {
        let place = Place::new();
        let vault = place.serve_with(RULES, settings);
        let mut core = vault.connect();
        // The deadlines hold for the second question too.
        assert_ne!(core.find_device(PHONE), Got::Closed);
        let began = Instant::now();
        core.0.write_all(sent).unwrap();
        assert_eq!(core.hear(), Got::Closed);
        assert!(began.elapsed() >= Duration::from_millis(1_900));
        assert!(began.elapsed() < GUARD);
    };
    let idle = Settings {
        idle: SHORT,
        ..settings
    };
    // Each byte may come late, but not the whole.
    let frame = Settings {
        frame: SHORT,
        ..settings
    };
    thread::scope(|scope| {
        scope.spawn(|| closes_after(idle, &[]));
        for sent in [1, 4, 5, question.len() - 1] {
            let (closes_after, sent) = (&closes_after, &question[..sent]);
            scope.spawn(move || closes_after(frame, sent));
        }
    });
}

/// The time between two questions is not that of a question.
#[test]
fn a_question_that_comes_in_single_bytes_after_a_pause_is_answered() {
    let place = Place::new();
    let settings = Settings {
        frame: Duration::from_secs(10),
        ..place.settings()
    };
    let vault = place.serve_with(RULES, settings);
    let mut core = vault.connect();
    for _ in 0..2 {
        for byte in bytes(&CoreToAuth::FindDevice(Uuid(PHONE.0))) {
            core.0.write_all(&[byte]).unwrap();
            thread::sleep(Duration::from_millis(1));
        }
        assert!(matches!(core.hear(), Got::Device { .. }));
    }
}

#[test]
fn a_caller_that_has_closed_its_half_gets_its_answer_and_then_the_end() {
    let place = Place::new();
    let vault = place.serve();
    let mut core = vault.connect();
    core.send(&CoreToAuth::FindDevice(Uuid(PHONE.0)));
    core.0.shutdown(Shutdown::Write).unwrap();
    assert!(matches!(core.hear(), Got::Device { .. }));
    assert_eq!(core.hear(), Got::Closed);
    // In the middle of a question there is no answer.
    let mut core = vault.connect();
    core.0.write_all(&[0, 0, 0, 17, 0x32, 1]).unwrap();
    core.0.shutdown(Shutdown::Write).unwrap();
    assert_eq!(core.hear(), Got::Closed);
}

/// SCR-051, section 6: bytes of a second question that come early are no fault.
#[test]
fn questions_that_come_together_are_answered_in_their_order() {
    let place = Place::new();
    let vault = place.serve();
    let mut core = vault.connect();
    let devices = [PHONE, NOBODY, STRANGER, NOBODY];
    let questions = devices.map(|device| bytes(&CoreToAuth::FindDevice(Uuid(device.0))));
    core.0.write_all(&questions.concat()).unwrap();
    let heard = devices.map(|_| core.hear());
    let known = |account: AccountId| Got::Device {
        account: account.0,
        pubkey: KEY,
    };
    let wanted = [known(ACCOUNT), NOT_KNOWN, known(OTHER_ACCOUNT), NOT_KNOWN];
    assert_eq!(heard, wanted);
}

/// A header that is wrong ends the connection at once, though more bytes were announced.
#[test]
fn a_broken_frame_closes_the_connection_without_an_answer() {
    let place = Place::new();
    let vault = place.serve();
    let broken: [&[u8]; 8] = [
        &[0, 0, 0, 0],
        // One above the largest.
        &[0, 0, 1, 0x22],
        &[0xff; 4],
        // A type of nobody, a reserved one, one of the other direction, and a length that is not that of the type.
        &[0, 0, 0, 17, 0x01],
        &[0, 0, 0, 17, 0x40],
        &[0, 0, 0, 17, 0xb3],
        &[0, 0, 0, 18, 0x32],
        &[0, 0, 0, 1, 0x32],
    ];
    for bytes in broken {
        let mut core = vault.connect();
        core.0.write_all(bytes).unwrap();
        assert_eq!(core.hear(), Got::Closed, "{bytes:?}");
    }
    // The time in more bytes than it needs.
    let mut long = bytes(&CoreToAuth::Use(access("x", 1)));
    long.splice(5..6, [0x81, 0]);
    long[3] += 1;
    let mut core = vault.connect();
    core.0.write_all(&long).unwrap();
    assert_eq!(core.hear(), Got::Closed);
    assert_ne!(vault.connect().find_device(PHONE), Got::Closed);
}

#[test]
fn a_caller_that_never_reads_is_closed_and_its_place_is_free() {
    let place = Place::new();
    let settings = Settings {
        connections: 1,
        answer: SHORT,
        ..place.settings()
    };
    let vault = place.serve_with(RULES, settings);
    let mut rude = vault.connect().0;
    let questions = bytes(&CoreToAuth::FindDevice(Uuid(PHONE.0))).repeat(100);
    // Until the listener has closed, because its answers did not fit any more.
    until("the end", || rude.write_all(&questions).is_err());
    until("a free place", || {
        let mut core = vault.connect();
        core.0
            .write_all(&bytes(&CoreToAuth::FindDevice(Uuid(PHONE.0))))
            .is_ok()
            && core.hear() != Got::Closed
    });
}

/// Ruling 7. The caller is gone before its login is stored, and all three steps of the login happen.
#[test]
fn a_call_whose_caller_is_gone_is_finished() {
    let place = Place::new();
    let vault = place.serve();
    let mut core = vault.connect();
    let old = core.log_in(PHONE, NOW);
    core.guess(PHONE);
    vault.wait(1);
    let ke3 = core.begin::<Cheap>(PHONE, PASSWORD);
    let disk = vault.answers.writer.blocking_lock();
    core.send(&login_finish(PHONE, &ke3, NOW));
    until("the finish", || {
        vault.answers.guesses.blocking_lock().is_storing(PHONE)
    });
    drop(core);
    drop(disk);
    let mut core = vault.connect();
    until("the login", || {
        core.find_access(&old.access, NOW) == NOT_KNOWN
    });
    until("the count", || {
        !vault.answers.guesses.blocking_lock().is_storing(PHONE)
    });
    assert!(matches!(core.guess(PHONE), Got::LoginAnswer(_)));
}

#[test]
fn at_the_end_a_question_that_was_read_is_answered_and_idle_connections_are_closed() {
    let place = Place::new();
    let mut vault = place.serve();
    let (mut idle, mut half, mut busy) = (vault.connect(), vault.connect(), vault.connect());
    let pair = busy.log_in(PHONE, NOW);
    assert_ne!(idle.find_device(PHONE), Got::Closed);
    half.0.write_all(&[0, 0, 0]).unwrap();
    let answers = Arc::clone(&vault.answers);
    let disk = answers.writer.blocking_lock();
    busy.send(&CoreToAuth::LogOut(access(&pair.access, NOW)));
    // Until it waits for the writer, which has one more owner then.
    until("the question", || Arc::strong_count(&answers.writer) == 2);
    vault.quit();
    assert_eq!(idle.hear(), Got::Closed);
    assert_eq!(half.hear(), Got::Closed);
    assert!(UnixStream::connect(&vault.socket).is_err());
    assert!(!vault.thread.as_ref().unwrap().is_finished());
    drop(disk);
    assert_eq!(busy.hear(), Got::Done);
    assert_eq!(busy.hear(), Got::Closed);
    vault.ended();
}

/// Each has something wrong in it. The database has not changed and no wait has moved.
#[test]
fn a_question_for_enrolment_a_link_or_recovery_fails_and_writes_nothing() {
    use inkfold_evp::{AddDevice, Enrol, Recover, RegisterStart};
    let (account, device, pubkey) = (Uuid([0xa3; 16]), Uuid(NOBODY.0), KEY);
    // 32 bytes of 1 are no point of the group.
    let upload = || Zeroizing::new([[1; 32]; 6]);
    let start = |first| {
        CoreToAuth::RegisterStart(RegisterStart {
            account: Uuid(ACCOUNT.0),
            request: [1; 32],
            first,
        })
    };
    let questions = [
        (start(true), ALREADY_STORED),
        (start(false), MALFORMED),
        (
            CoreToAuth::Enrol(Enrol {
                account,
                device,
                pubkey,
                upload: upload(),
                recovery: [2; 32],
            }),
            MALFORMED,
        ),
        (
            // The device has another key.
            CoreToAuth::AddDevice(AddDevice {
                account: Uuid(ACCOUNT.0),
                device: Uuid(PHONE.0),
                pubkey: [4; 32],
            }),
            ALREADY_STORED,
        ),
        (CoreToAuth::FindRecovery([2; 32]), NOT_KNOWN),
        (
            CoreToAuth::Recover(Recover {
                account: Uuid(ACCOUNT.0),
                device,
                pubkey,
                upload: upload(),
                body: [3; 32],
            }),
            MALFORMED,
        ),
    ];
    let place = Place::new();
    let vault = place.serve();
    let watcher = inkfold_tenancy::open_database(&place.database()).unwrap();
    // It moves when another connection commits.
    let version = || -> i64 {
        let sql = "PRAGMA data_version";
        watcher.query_row(sql, [], |row| row.get(0)).unwrap()
    };
    let before = version();
    let mut core = vault.connect();
    for (question, refused) in questions.iter().chain(&questions) {
        assert_eq!(core.ask(question), *refused);
    }
    assert_eq!(version(), before);
    assert_eq!(vault.counted("refused_waits"), 0);
    // The password still opens the account at once, and that is a write which the watcher sees.
    core.log_in(PHONE, NOW);
    assert_ne!(version(), before);
}
