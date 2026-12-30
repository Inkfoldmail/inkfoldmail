//! Each row of the order of refusals, and two faults at once.

use super::*;

const SMTPD: Caller = Caller::Known(Role::EdgeSmtpd);
const OUT: Caller = Caller::Known(Role::EdgeOut);
const SIGN: Option<Operation> = Some(Operation::SignTls);
const SEAL: Option<Operation> = Some(Operation::SignSeal);

fn entry(caller: Caller, operation: Option<Operation>, outcome: Outcome) -> Entry {
    Entry {
        caller,
        operation,
        outcome,
        count: 1,
    }
}

pub fn failing_audit() -> FakeAudit {
    FakeAudit {
        fails: true,
        ..FakeAudit::default()
    }
}

pub fn hanging_on(outcome: Outcome) -> FakeAudit {
    FakeAudit {
        hangs_on: Some(outcome),
        ..FakeAudit::default()
    }
}

/// A daemon that counts how often its key is used.
fn counting(audit: FakeAudit, change: impl FnOnce(&mut Settings)) -> (Running, impl Fn() -> usize) {
    let signer = FakeSigner::default();
    let used = Arc::clone(&signer.used);
    let key = TlsKey::with(Box::new(signer));
    let running = start_with(IpcFrames, key, audit, change);
    (running, move || used.load(Ordering::SeqCst))
}

#[test]
fn a_whole_request_of_edge_smtpd_is_signed_and_the_connection_stays() {
    let running = start(|_| {});
    let mut client = running.connect();
    for hash in [&[9; 32][..], &[8; 48]] {
        let Reply::Signature(signature) = client.ask(SCHEME, hash) else {
            panic!("no signature");
        };
        let bytes = crate::key::tests::signed_bytes(hash);
        assert!(P256.verifies(7, &bytes, &signature));
    }
    let signed = entry(SMTPD, SIGN, Outcome::Signed);
    assert_eq!(running.entries(), [signed, signed]);
}

#[test]
fn a_wrong_uid_reads_the_end_and_nothing_else() {
    // With an audit that fails, too: there is nothing to give in its place.
    for audit in [FakeAudit::default(), failing_audit()] {
        let (running, used) = counting(audit, as_nobody);
        assert_eq!(running.connect().reply(), Reply::Closed);
        assert_eq!(running.connect().ask(SCHEME, &HASH), Reply::Closed);
        // Rows 1 and 2 at once: the bytes are not even read.
        let mut broken = running.connect();
        broken.send(&[0xff; 9]);
        assert_eq!(broken.reply(), Reply::Closed);
        // The last entry of an audit that fails has all of them again.
        wait_until(|| {
            total(&running.kept) == 3
                || running.entries().last().is_some_and(|last| last.count == 3)
        });
        let refused = entry(Caller::Uid(running.mine), None, Outcome::UnknownCaller);
        for entry in running.entries() {
            let count = entry.count;
            assert_eq!(entry, Entry { count, ..refused });
        }
        assert_eq!(used(), 0);
    }
}

#[test]
fn a_peer_without_a_uid_is_refused() {
    let audit = FakeAudit::default();
    let entries = Arc::clone(&audit.entries);
    let daemon = Daemon::new(
        settings(71),
        P256.load(7),
        link_key(),
        seal_key(),
        no_domains(),
        IpcFrames,
        audit,
    )
    .unwrap();
    assert!(daemon.admit(Some(Role::EdgeSmtpd), None).is_none());
    write_until(daemon, || !lock(&entries).is_empty());
    let refused = entry(Caller::OtherUid, None, Outcome::UnknownCaller);
    assert_eq!(*lock(&entries), [refused]);
}

/// Runs the task that writes the counts, until `done`.
fn write_until(daemon: Daemon<IpcFrames, FakeAudit>, done: impl Fn() -> bool) {
    runtime().block_on(async {
        let mut writer = JoinSet::new();
        writer.spawn(Arc::new(daemon).write_refusals());
        let waiting = async {
            while !done() {
                sleep(Duration::from_millis(1)).await;
            }
        };
        timeout(LONG, waiting).await.unwrap();
    });
}

fn refusal(settings: Settings) -> Option<SettingsRefused> {
    let audit = FakeAudit::default();
    Daemon::new(
        settings,
        P256.load(7),
        link_key(),
        seal_key(),
        no_domains(),
        IpcFrames,
        audit,
    )
    .err()
}

#[test]
fn inv_5_a_zero_that_switches_a_limit_off_is_refused_at_the_start() {
    let mut window = settings(71);
    window.window = Duration::ZERO;
    let mut pause = settings(71);
    pause.accept_pause = Duration::ZERO;
    let texts = [window, pause].map(|settings| refusal(settings).unwrap().to_string());
    assert_eq!(
        texts,
        [
            "the window of requests is zero",
            "the pause after a failed accept is zero"
        ]
    );
    let uids = SettingsRefused::from(UidsRefused);
    assert_eq!(uids.to_string(), UidsRefused.to_string());
}

#[test]
fn inv_5_every_other_zero_is_the_strictest_limit() {
    let running = start(|settings| settings.read_deadline = Duration::ZERO);
    let mut slow = running.connect();
    slow.send(&[0]);
    assert_eq!(slow.reply(), Reply::Closed);
    let audit = hanging_on(Outcome::Signed);
    let running = start_with(IpcFrames, P256.load(7), audit, |settings| {
        settings.audit_deadline = Duration::ZERO;
    });
    assert_eq!(running.connect().ask(SCHEME, &HASH), FAILED);
    let audit = FakeAudit::default();
    let running = start_with(NeverAnswers, P256.load(7), audit, |settings| {
        settings.write_deadline = Duration::ZERO;
    });
    assert_eq!(running.connect().ask(SCHEME, &HASH), Reply::Closed);
}

#[test]
fn the_uids_are_checked_at_the_start() {
    let mut shared = settings(71);
    shared.edge_out.uid = 71;
    for refused in [shared, settings(0)] {
        assert_eq!(refusal(refused), Some(UidsRefused.into()));
    }
}

#[test]
fn a_broken_request_closes_without_an_answer() {
    // As `edge-out` as well (rows 2 and 3 at once), and with no request left (rows 2 and 4).
    type Change = fn(&mut Settings);
    let changes: [(Change, Caller); 3] = [
        (|_| {}, SMTPD),
        (as_edge_out, OUT),
        (|settings| settings.sign_tls_requests = 0, SMTPD),
    ];
    for (change, caller) in changes {
        let (running, used) = counting(FakeAudit::default(), change);
        let mut client = running.connect();
        client.send(&[0, 0, 0, 36, 0x13]);
        assert_eq!(client.reply(), Reply::Closed);
        let mut cut = running.connect();
        cut.send(&frame(SCHEME, &HASH)[..20]);
        cut.0.shutdown(std::net::Shutdown::Write).unwrap();
        assert_eq!(cut.reply(), Reply::Closed);
        assert_eq!(running.entries(), [entry(caller, None, Outcome::Broken); 2]);
        assert_eq!(used(), 0);
    }
}

#[test]
fn edge_out_may_not_ask_for_a_tls_signature_and_is_closed() {
    let (running, used) = counting(FakeAudit::default(), as_edge_out);
    let mut client = running.connect();
    // Two requests at once: the second gets no answer.
    client.send(&frame(SCHEME, &HASH).repeat(2));
    assert_eq!(client.reply(), NOT_ALLOWED);
    assert_eq!(client.reply(), Reply::Closed);
    assert_eq!(running.entries(), [entry(OUT, SIGN, Outcome::NotAllowed)]);
    assert_eq!(used(), 0);
}

#[test]
fn not_allowed_goes_before_over_the_limit_and_a_wrong_value() {
    let (running, _) = counting(FakeAudit::default(), |settings| {
        as_edge_out(settings);
        settings.sign_tls_requests = 0;
    });
    assert_eq!(running.connect().ask(SCHEME, &HASH), NOT_ALLOWED);
    assert_eq!(running.connect().ask(0, &[9; 33]), NOT_ALLOWED);
}

#[test]
fn over_the_limit_goes_before_a_wrong_value() {
    let (running, used) = counting(FakeAudit::default(), |settings| {
        settings.sign_tls_requests = 0;
    });
    let mut client = running.connect();
    assert_eq!(client.ask(0, &[9; 33]), OVER_LIMIT);
    assert_eq!(client.ask(SCHEME, &HASH), OVER_LIMIT);
    assert_eq!(
        running.entries(),
        [entry(SMTPD, SIGN, Outcome::OverLimit); 2]
    );
    assert_eq!(used(), 0);
}

#[test]
fn a_wrong_value_is_refused_and_the_connection_stays() {
    let running = start(|_| {});
    let mut client = running.connect();
    assert_eq!(client.ask(0x0807, &HASH), WRONG_VALUE);
    assert_eq!(client.ask(SCHEME, &[9; 33]), WRONG_VALUE);
    assert_eq!(client.ask(SCHEME, &[9; 31]), WRONG_VALUE);
    assert!(client.signs());
    let [refused @ .., last] = &*running.entries() else {
        panic!("no entry");
    };
    assert_eq!(refused, [entry(SMTPD, SIGN, Outcome::WrongValue); 3]);
    assert_eq!(last.outcome, Outcome::Signed);
}

#[test]
fn a_signer_that_fails_gives_failed_and_the_connection_stays() {
    let signer = FakeSigner {
        fails: true,
        ..FakeSigner::default()
    };
    let key = TlsKey::with(Box::new(signer));
    let running = start_with(IpcFrames, key, FakeAudit::default(), |_| {});
    let mut client = running.connect();
    assert_eq!(client.ask(SCHEME, &HASH), FAILED);
    assert_eq!(client.ask(SCHEME, &HASH), FAILED);
    assert_eq!(
        running.entries(),
        [entry(SMTPD, SIGN, Outcome::SigningFailed); 2]
    );
}

#[test]
fn an_audit_that_fails_gives_failed_and_no_signature() {
    let (running, _) = counting(failing_audit(), |settings| settings.sign_tls_requests = 2);
    let mut client = running.connect();
    assert_eq!(client.ask(SCHEME, &HASH), FAILED);
    // SCR-051, section 8: this answer goes before a wrong value and over the limit.
    assert_eq!(client.ask(0, &HASH), FAILED);
    assert_eq!(client.ask(SCHEME, &HASH), FAILED);
    assert_eq!(
        running.outcomes(),
        [Outcome::Signed, Outcome::WrongValue, Outcome::OverLimit]
    );
}

#[test]
fn an_audit_that_fails_still_closes_on_what_is_not_the_callers() {
    let (running, _) = counting(failing_audit(), as_edge_out);
    let mut client = running.connect();
    client.send(&frame(SCHEME, &HASH).repeat(2));
    assert_eq!(client.reply(), FAILED);
    assert_eq!(client.reply(), Reply::Closed);
    assert_eq!(running.outcomes(), [Outcome::NotAllowed]);
}

#[test]
fn inv_5_an_audit_that_hangs_gives_failed_and_no_signature() {
    let (running, _) = counting(hanging_on(Outcome::Signed), |settings| {
        settings.audit_deadline = Duration::from_millis(50);
    });
    let mut client = running.connect();
    assert_eq!(client.ask(SCHEME, &HASH), FAILED);
    // The connection stays.
    assert_eq!(client.ask(0, &HASH), WRONG_VALUE);
}

#[test]
fn inv_5_an_audit_that_hangs_on_refusals_does_not_stop_the_next_caller() {
    let audit = hanging_on(Outcome::TooManyConnections);
    let running = start_with(IpcFrames, P256.load(7), audit, |settings| {
        settings.edge_smtpd.connections = 1;
        settings.audit_deadline = Duration::from_millis(50);
    });
    let mut first = running.connect();
    assert!(first.signs());
    let mut second = running.connect();
    let begun = Instant::now();
    while running.outcomes().len() < 2 {
        assert!(begun.elapsed() < LONG);
        thread::yield_now();
    }
    first.0.shutdown(std::net::Shutdown::Write).unwrap();
    assert_eq!(second.reply(), Reply::Closed);
    assert_eq!(first.reply(), Reply::Closed);
    assert!(running.connect().signs());
    let expected = [
        Outcome::Signed,
        Outcome::TooManyConnections,
        Outcome::Signed,
    ];
    assert_eq!(running.outcomes(), expected);
}

#[test]
fn a_right_seal_request_fails_and_a_wrong_epoch_is_a_wrong_value() {
    // A daemon without a seal key.
    let (running, used) = counting(FakeAudit::default(), without_a_seal_key);
    let mut client = running.connect();
    assert_eq!(client.ask_seal(EPOCH), FAILED);
    let expected = [entry(SMTPD, SEAL, Outcome::NoSealKey)];
    assert_eq!(running.entries(), expected);
    assert_eq!(used(), 0);
    assert!(client.signs());
    // A daemon with one: only it has an epoch.
    let (running, used) = counting(FakeAudit::default(), |_| {});
    let mut client = running.connect();
    assert_eq!(client.ask_seal(EPOCH + 1), WRONG_VALUE);
    assert_eq!(client.ask_seal(EPOCH - 1), WRONG_VALUE);
    let expected = [entry(SMTPD, SEAL, Outcome::WrongValue); 2];
    assert_eq!(running.entries(), expected);
    assert_eq!(used(), 0);
    assert!(client.signs());
}

#[test]
fn the_order_of_refusals_holds_for_a_seal_too() {
    // Rows 3 and 4 at once, and rows 3 and 5.
    let (running, _) = counting(FakeAudit::default(), |settings| {
        as_edge_out(settings);
        settings.sign_seal_requests = 0;
    });
    let mut client = running.connect();
    assert_eq!(client.ask_seal(EPOCH + 1), NOT_ALLOWED);
    assert_eq!(client.reply(), Reply::Closed);
    assert_eq!(running.entries(), [entry(OUT, SEAL, Outcome::NotAllowed)]);
    // Rows 4 and 5, with a seal key. The right epoch is over the limit too.
    let (running, _) = counting(FakeAudit::default(), |settings| {
        settings.sign_seal_requests = 0;
    });
    let mut client = running.connect();
    assert_eq!(client.ask_seal(EPOCH + 1), OVER_LIMIT);
    assert_eq!(client.ask_seal(EPOCH), OVER_LIMIT);
    // Rows 4 and 6, without a seal key.
    let (running, _) = counting(FakeAudit::default(), |settings| {
        without_a_seal_key(settings);
        settings.sign_seal_requests = 0;
    });
    assert_eq!(running.connect().ask_seal(EPOCH), OVER_LIMIT);
}

#[test]
fn an_audit_that_fails_goes_before_a_wrong_epoch() {
    let (running, _) = counting(failing_audit(), |_| {});
    let mut client = running.connect();
    assert_eq!(client.ask_seal(EPOCH + 1), FAILED);
    assert_eq!(client.ask_seal(EPOCH), FAILED);
    assert_eq!(running.outcomes(), [Outcome::WrongValue, Outcome::Signed]);
}
