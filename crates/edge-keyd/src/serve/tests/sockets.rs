//! One daemon on three sockets: each serves one role, and the third nobody.

use super::*;

/// This process has one role. On the sockets of the others it is a stranger with its number.
#[test]
fn a_caller_on_the_socket_of_another_role_or_of_nobody_is_closed_without_a_byte() {
    let example = dkim::example();
    let as_smtpd = |_: &mut Settings| {};
    for (change, request) in [
        (as_smtpd as fn(&mut Settings), frame(SCHEME, &HASH)),
        (as_edge_out, example),
    ] {
        let running = dkim::start(FakeAudit::default(), change);
        for path in [running.other(), running.of_nobody()] {
            let mut stranger = Client::connect(&path);
            // Nothing is asked for yet, so it is not the request that is refused.
            assert_eq!(stranger.reply(), Reply::Closed);
            let mut stranger = Client::connect(&path);
            stranger.send(&request);
            assert_eq!(stranger.reply(), Reply::Closed);
        }
        let refused = || {
            let entries = running.entries();
            let refused = entries.iter().filter(|entry| {
                entry.caller == Caller::Uid(running.mine)
                    && entry.outcome == Outcome::UnknownCaller
                    && entry.operation.is_none()
            });
            refused.map(|entry| entry.count).sum::<u64>()
        };
        wait_until(|| refused() >= 4);
        assert_eq!(refused(), 4);

        // On its own socket the same request is served.
        let mut client = running.connect();
        client.send(&request);
        assert!(client.0.read(&mut [0]).unwrap() > 0);
        assert_eq!(running.outcomes().last(), Some(&Outcome::Signed));
    }
}

/// Each socket has a loop of its own, and while one entry hangs no other is sent, whichever socket it is about.
#[test]
fn inv_5_the_refused_connections_of_all_sockets_are_written_by_one_task() {
    let audit = FakeAudit {
        hangs_on: Some(Outcome::UnknownCaller),
        ..FakeAudit::default()
    };
    let running = start_with(IpcFrames, P256.load(7), audit, as_nobody);
    let begun = Instant::now();
    wait_until(|| {
        for path in [&running.path, &running.other(), &running.of_nobody()] {
            assert_eq!(Client::connect(path).reply(), Reply::Closed);
        }
        // More than two rounds.
        begun.elapsed() > Duration::from_millis(2500)
    });
    assert_eq!(running.entries().len(), 1);
}
