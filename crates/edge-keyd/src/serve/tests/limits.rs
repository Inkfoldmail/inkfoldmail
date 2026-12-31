//! Below, at and above each limit.

use super::*;

#[test]
fn inv_5_connections_of_one_role() {
    let running = start(|settings| settings.edge_smtpd.connections = 2);
    let (mut first, mut second) = (running.connect(), running.connect());
    assert!(first.signs() && second.signs());
    let mut third = running.connect();
    third.send(&[0xff; 9]);
    assert_eq!(third.reply(), Reply::Closed);
    wait_until(|| running.entries().len() == 3);
    let refused = running.entries().pop().unwrap();
    assert_eq!(refused.outcome, Outcome::TooManyConnections);
    assert_eq!(refused.caller, Caller::Known(Role::EdgeSmtpd));
    assert_eq!(refused.count, 1);
    // The place is free as soon as the end of the old connection is seen.
    first.0.shutdown(std::net::Shutdown::Write).unwrap();
    assert_eq!(first.reply(), Reply::Closed);
    assert!(running.connect().signs());
    assert!(second.signs());
}

/// The UIDs are given here, because two real ones need root (see `uids.rs`).
#[test]
fn inv_5_a_full_role_does_not_stop_the_other() {
    let mut settings = settings(71);
    settings.edge_smtpd.connections = 1;
    settings.edge_out.connections = 1;
    let daemon = Daemon::new(
        settings,
        P256.load(7),
        link_key(),
        seal_key(),
        no_domains(),
        IpcFrames,
        FakeAudit::default(),
    )
    .unwrap();
    let smtpd = daemon.admit(Some(Role::EdgeSmtpd), Some(71));
    assert!(smtpd.is_some());
    assert!(daemon.admit(Some(Role::EdgeSmtpd), Some(71)).is_none());
    let (role, _place) = daemon.admit(Some(Role::EdgeOut), Some(72)).unwrap();
    assert_eq!(role, Role::EdgeOut);
    assert!(daemon.admit(Some(Role::EdgeOut), Some(72)).is_none());
    drop(smtpd);
    assert!(daemon.admit(Some(Role::EdgeSmtpd), Some(71)).is_some());
}

#[test]
fn inv_5_requests_of_one_role_on_all_its_connections() {
    let running = start(|settings| settings.sign_tls_requests = 3);
    let (mut first, mut second) = (running.connect(), running.connect());
    assert!(first.signs());
    // A refused request counts too.
    assert_eq!(second.ask(0, &HASH), WRONG_VALUE);
    assert!(second.signs());
    assert_eq!(first.ask(SCHEME, &HASH), OVER_LIMIT);
    assert_eq!(second.ask(SCHEME, &HASH), OVER_LIMIT);
}

#[test]
fn inv_5_the_next_window_starts_from_zero() {
    let window = Duration::from_millis(300);
    let running = start(|settings| {
        settings.sign_tls_requests = 0;
        settings.window = window;
    });
    assert_eq!(running.connect().ask(SCHEME, &HASH), OVER_LIMIT);
    let running = start(|settings| {
        settings.sign_tls_requests = 1;
        settings.window = window;
    });
    let mut client = running.connect();
    for _ in 0..3 {
        assert!(client.signs());
        thread::sleep(window);
    }
}

#[test]
fn inv_5_the_budget_is_charged_before_the_bytes_come() {
    let running = start(|_| {});
    let mut client = running.connect();
    assert!(matches!(client.ask(SCHEME, &[9; 48]), Reply::Signature(_)));
    // One byte more than the budget is announced, and nothing is sent after that.
    client.send(&[0, 0, 0, 54]);
    assert_eq!(client.reply(), Reply::Closed);
    let mut client = running.connect();
    client.send(&[0xff; 4]);
    assert_eq!(client.reply(), Reply::Closed);
    assert_eq!(
        running.outcomes(),
        [Outcome::Signed, Outcome::OverBudget, Outcome::OverBudget]
    );
}

#[test]
fn inv_5_one_byte_at_a_time_meets_the_deadline() {
    let running = start(|settings| settings.read_deadline = Duration::from_millis(100));
    let mut client = running.connect();
    let begun = Instant::now();
    for byte in frame(SCHEME, &HASH) {
        client.send(&[byte]);
        thread::sleep(Duration::from_millis(10));
        if running.outcomes() == [Outcome::TimedOut] {
            break;
        }
    }
    assert_eq!(client.reply(), Reply::Closed);
    assert!(begun.elapsed() >= Duration::from_millis(100));
    assert_eq!(running.outcomes(), [Outcome::TimedOut]);
}

#[test]
fn an_idle_connection_stays_open() {
    let deadline = Duration::from_millis(100);
    let running = start(|settings| settings.read_deadline = deadline);
    let mut client = running.connect();
    thread::sleep(3 * deadline);
    assert!(client.signs());
    thread::sleep(3 * deadline);
    assert!(client.signs());
}

#[test]
fn inv_5_an_answer_that_cannot_be_written_meets_the_deadline() {
    let running = start_with(
        NeverAnswers,
        P256.load(7),
        FakeAudit::default(),
        |settings| {
            settings.write_deadline = Duration::from_millis(50);
        },
    );
    assert_eq!(running.connect().ask(SCHEME, &HASH), Reply::Closed);
    assert_eq!(running.outcomes(), [Outcome::Signed]);
}

/// Refuses every request without reading a byte of it.
struct ReadsNothing;

impl Frames for ReadsNothing {
    fn read(
        &self,
        _: Role,
        _: &mut (impl AsyncRead + Unpin + Send),
        _: Budget,
    ) -> impl Future<Output = Result<Request, Unreadable>> + Send {
        std::future::ready(Err(Unreadable::Broken))
    }

    async fn write(
        &self,
        stream: &mut (impl AsyncWrite + Unpin + Send),
        answer: &Answer,
    ) -> io::Result<()> {
        IpcFrames.write(stream, answer).await
    }
}

#[test]
fn inv_5_only_the_first_byte_is_taken_before_the_budget() {
    let audit = FakeAudit::default();
    let daemon = Daemon::new(
        settings(71),
        P256.load(7),
        link_key(),
        seal_key(),
        no_domains(),
        ReadsNothing,
        audit,
    )
    .unwrap();
    runtime().block_on(async {
        let (mut client, mut stream) = UnixStream::pair().unwrap();
        client.write_all(b"123456789").await.unwrap();
        drop(client);
        daemon.converse(Role::EdgeSmtpd, &mut stream).await;
        let mut left = Vec::new();
        stream.read_to_end(&mut left).await.unwrap();
        assert_eq!(left, b"23456789");
    });
}

#[test]
fn inv_5_each_operation_has_a_limit_of_its_own() {
    let running = start(|settings| settings.sign_seal_requests = 1);
    let mut client = running.connect();
    assert_eq!(client.ask_seal(EPOCH + 1), WRONG_VALUE);
    assert_eq!(client.ask_seal(EPOCH), OVER_LIMIT);
    assert!(client.signs() && client.signs());
    let running = start(|settings| settings.sign_tls_requests = 1);
    let mut client = running.connect();
    assert!(client.signs());
    assert_eq!(client.ask(SCHEME, &HASH), OVER_LIMIT);
    assert_eq!(client.ask_seal(EPOCH), seal_of(&HASH));
    assert_eq!(client.ask_seal(EPOCH), seal_of(&HASH));
}

/// The roles are given here, as above.
#[test]
fn inv_5_edge_out_does_not_use_up_a_limit_of_edge_smtpd() {
    let mut settings = settings(71);
    settings.sign_tls_requests = 1;
    settings.sign_seal_requests = 1;
    let daemon = Daemon::new(
        settings,
        P256.load(7),
        link_key(),
        seal_key(),
        no_domains(),
        IpcFrames,
        FakeAudit::default(),
    )
    .unwrap();
    let requests = [
        Request::SignTls {
            scheme: SCHEME,
            transcript_hash: Redacted::new(HASH.to_vec()),
        },
        Request::SignSeal {
            seal_epoch: EPOCH,
            digest: Redacted::new(HASH),
        },
    ];
    runtime().block_on(async {
        for request in requests.iter().chain(&requests) {
            let answer = daemon.decide(Role::EdgeOut, request).await;
            assert!(matches!(answer, Answer::Refused(Refusal::NotAllowed)));
        }
        let [tls, seal] = &requests;
        let answer = daemon.decide(Role::EdgeSmtpd, tls).await;
        assert!(matches!(answer, Answer::TlsSignature(_)));
        let answer = daemon.decide(Role::EdgeSmtpd, seal).await;
        assert!(matches!(answer, Answer::SealSignature(_)));
    });
}

#[test]
fn inv_5_a_caller_that_never_reads_is_closed_and_another_is_served_meanwhile() {
    let write_deadline = Duration::from_millis(500);
    let key = TlsKey::with(Box::new(FakeSigner::default()));
    let running = start_with(IpcFrames, key, FakeAudit::default(), |settings| {
        settings.write_deadline = write_deadline;
    });
    let mut other = running.connect();
    let mut never_reads = running.connect().0;
    never_reads.set_nonblocking(true).unwrap();
    let request = frame(SCHEME, &HASH);
    let begun = Instant::now();
    let (mut sent, mut served) = (0, 0);
    let error = loop {
        assert!(begun.elapsed() < LONG, "it was not closed");
        match never_reads.write(&request[sent % request.len()..]) {
            Ok(more) => sent += more,
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                // The daemon reads nothing more, because its answer is stuck.
                assert!(other.signs());
                served += 1;
            }
            Err(error) => break error.kind(),
        }
    };
    let closed = [ErrorKind::BrokenPipe, ErrorKind::ConnectionReset];
    assert!(closed.contains(&error), "{error:?}");
    assert!(begun.elapsed() >= write_deadline);
    assert!(served > 0);
    assert!(other.signs());
}
