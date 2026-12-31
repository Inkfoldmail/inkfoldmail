//! Refused connections and the audit: nobody waits, and each is counted once.

use super::*;

const MANY: u64 = 1000;

/// A daemon with one place for this process, and the connection that has it.
fn full(audit: FakeAudit, audit_deadline: Duration) -> (Running, Client) {
    let running = start_with(IpcFrames, P256.load(7), audit, |settings| {
        settings.edge_smtpd.connections = 1;
        settings.audit_deadline = audit_deadline;
    });
    let mut first = running.connect();
    assert!(first.signs());
    (running, first)
}

fn refuse(running: &Running, times: u64) {
    for _ in 0..times {
        assert_eq!(running.connect().reply(), Reply::Closed);
    }
}

/// How many refused connections are in the audit.
fn recorded(running: &Running) -> u64 {
    let kept = lock(&running.kept);
    let refused = kept.iter().filter(|entry| entry.operation.is_none());
    refused
        .inspect(|entry| assert_eq!(entry.outcome, Outcome::TooManyConnections))
        .map(|entry| entry.count)
        .sum()
}

#[test]
fn inv_5_the_accept_loop_does_not_wait_for_an_audit_that_hangs() {
    for audit_deadline in [Duration::from_millis(50), Duration::from_secs(60)] {
        let audit = FakeAudit {
            hangs_on: Some(Outcome::TooManyConnections),
            ..FakeAudit::default()
        };
        let begun = Instant::now();
        let (running, first) = full(audit, audit_deadline);
        refuse(&running, MANY);
        first.0.shutdown(std::net::Shutdown::Write).unwrap();
        let mut first = first;
        assert_eq!(first.reply(), Reply::Closed);
        assert!(running.connect().signs());
        let took = begun.elapsed();
        assert!(took < LONG, "{took:?}");
        println!("audit deadline {audit_deadline:?}: {took:?}");
    }
}

#[test]
fn many_refusals_give_few_entries_and_none_is_missing() {
    for acts in [vec![], vec![Act::Fails; 2]] {
        // `full` has one entry of its own first.
        let audit = FakeAudit::default();
        let first = Arc::clone(&audit.first);
        let (running, _first) = full(audit, LONG);
        lock(&first).extend(acts);
        let begun = Instant::now();
        refuse(&running, MANY);
        wait_until(|| recorded(&running) >= MANY);
        assert_eq!(recorded(&running), MANY);
        // One for each round that has begun, and the one of `full`.
        let rounds = usize::try_from(begun.elapsed().as_secs()).unwrap() + 1;
        assert!(running.entries().len() <= rounds + 1);
    }
}

#[test]
fn a_refusal_whose_entry_is_late_is_counted_once() {
    let audit = FakeAudit::default();
    let first = Arc::clone(&audit.first);
    let (running, _first) = full(audit, Duration::from_millis(20));
    lock(&first).push_back(Act::IsLate(Duration::from_millis(300)));
    refuse(&running, 3);
    wait_until(|| recorded(&running) >= 3);
    // An entry that is sent again would come with this one or before it.
    refuse(&running, 1);
    wait_until(|| recorded(&running) >= 4);
    assert_eq!(recorded(&running), 4);
}

#[test]
fn an_entry_that_is_late_is_waited_for() {
    let audit = FakeAudit::default();
    let first = Arc::clone(&audit.first);
    let (running, _first) = full(audit, Duration::from_millis(20));
    lock(&first).push_back(Act::IsKeptLate(Duration::from_millis(300)));
    refuse(&running, 3);
    wait_until(|| recorded(&running) == 3);
    // The one of `full`, and one that was sent once.
    assert_eq!(running.entries().len(), 2);
}

#[test]
fn a_writing_task_that_ended_is_started_again_at_the_next_refusal() {
    let _alone = lock(&ENDS_THE_TASK);
    let audit = FakeAudit::default();
    let first = Arc::clone(&audit.first);
    let (running, _first) = full(audit, LONG);
    lock(&first).push_back(Act::Panics);
    refuse(&running, 2);
    wait_until(|| running.entries().len() == 2);
    // The two are lost with the task. The end of the task may show only after the next refusal.
    wait_until(|| {
        refuse(&running, 1);
        recorded(&running) > 0
    });
    assert_eq!(running.entries()[1].count, 2);
}

#[test]
fn the_writing_task_ends_with_serve() {
    let audit = FakeAudit {
        hangs_on: Some(Outcome::UnknownCaller),
        ..FakeAudit::default()
    };
    let entries = Arc::clone(&audit.entries);
    let path = new_path();
    runtime().block_on(async {
        let listener = UnixListener::bind(&path).unwrap();
        // No process here has these UIDs.
        let settings = settings(u32::MAX - 2);
        let daemon = Arc::new(
            Daemon::new(
                settings,
                P256.load(7),
                link_key(),
                seal_key(),
                no_domains(),
                IpcFrames,
                audit,
            )
            .unwrap(),
        );
        let mut serving = JoinSet::new();
        let served = Arc::clone(&daemon);
        serving.spawn(async move { serve(listener, Some(Role::EdgeSmtpd), served).await });
        let _refused = UnixStream::connect(&path).await.unwrap();
        let ended = async {
            while lock(&entries).is_empty() {
                sleep(Duration::from_millis(1)).await;
            }
            // One here, one in `serve`, one in the task.
            assert_eq!(Arc::strong_count(&daemon), 3);
            serving.shutdown().await;
            while Arc::strong_count(&daemon) > 1 {
                sleep(Duration::from_millis(1)).await;
            }
        };
        timeout(LONG, ended).await.unwrap();
    });
    fs::remove_file(&path).unwrap();
}
