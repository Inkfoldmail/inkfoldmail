//! What stands behind the session hears of each accepted `MAIL`.

use std::marker::PhantomData;
use std::time::Duration;

use tokio::time::Instant;

use super::fakes::{NoTls, PEER, Run, Script, World, body, flight, lines, paused, run, run_tls};

/// The `EHLO` name and the sender of each.
fn mails(world: &World) -> Vec<(String, String)> {
    let text = |bytes: &[u8]| bytes.escape_ascii().to_string();
    let world = world.lock();
    let mails = world.mails.iter().map(|(peer, hello, sender)| {
        assert_eq!(*peer, PEER);
        (text(hello), text(sender))
    });
    mails.collect()
}

fn pairs(expected: &[(&str, &str)]) -> Vec<(String, String)> {
    let own = |(hello, sender): &(&str, &str)| ((*hello).into(), (*sender).into());
    expected.iter().map(own).collect()
}

#[test]
fn each_accepted_mail_comes_with_the_last_hello() {
    let mut flights = lines(&[
        "EHLO first.example",
        "MAIL FROM:<a@example.org>",
        "RSET",
        "MAIL FROM:<>",
        "EHLO second.example",
        "MAIL FROM:<@route.example:b@example.org>",
        "HELO third.example",
        "MAIL FROM:<c@example.org>",
    ]);
    flights.push(flight(1, b"EHLO \xff\r\n"));
    flights.push(flight(1, b"MAIL FROM:<\xfe>\r\n"));
    assert_eq!(
        mails(&run(flights)),
        pairs(&[
            ("first.example", "a@example.org"),
            ("first.example", ""),
            ("second.example", "b@example.org"),
            ("third.example", "c@example.org"),
            (r"\xff", r"\xfe"),
        ])
    );
}

#[test]
fn a_refused_mail_is_not_told() {
    let mut commands = vec![
        "MAIL FROM:<a@example.org>",
        "EHLO a",
        "MAIL FROM:<a@example.org> SIZE=52428801",
        "MAIL FROM:<a@example.org> X=1",
        "MAIL FROM:<@route>",
    ];
    assert_eq!(mails(&run(lines(&commands))), []);
    // The second is out of its place, and the last is one message too many.
    commands.extend(["MAIL FROM:<>", "MAIL FROM:<b@example.org>", "RSET"]);
    commands.extend(["MAIL FROM:<>", "RCPT TO:<b@x>", "BDAT 0 LAST"].repeat(3));
    commands.push("MAIL FROM:<fourth@example.org>");
    assert_eq!(mails(&run(lines(&commands))), pairs(&[("a", ""); 4]));
}

#[test]
fn the_name_from_before_tls_is_gone() {
    let world = run_tls(
        vec![],
        lines(&["MAIL FROM:<a@x>", "EHLO inside.example", "MAIL FROM:<b@x>"]),
    );
    assert_eq!(world.secure_replies()[0], "503 5.5.1");
    assert_eq!(mails(&world), pairs(&[("inside.example", "b@x")]));
}

/// Card T12c3a, test 8: a lookup that never answers is given up after 5 seconds, and the session goes on.
#[test]
fn a_lookup_that_never_answers_is_temporary() {
    let cases = [
        ("RCPT TO:<slow@example.com>", "451 4.7.0", vec![]),
        ("RCPT TO:<Postmaster>", "250 2.1.5", vec![None]),
    ];
    for (command, reply, accounts) in cases {
        let run = Run::new();
        run.world.lock().slow_postmaster = true;
        let mut all = vec!["EHLO client.example", "MAIL FROM:<a@example.org>", command];
        all.extend(["DATA", "QUIT"]);
        let mut flights = lines(&all);
        if accounts.is_empty() {
            flights.truncate(3);
            flights.extend(lines(&["NOOP"]));
        } else {
            flights.truncate(4);
            flights.push(body("Hi\r\n.\r\n"));
        }
        let script = Script::new(&run.world, flights);
        let world = run.world.clone();
        paused(async {
            let begun = Instant::now();
            let session = tokio::spawn(run.serve(script, NoTls(PhantomData)));
            tokio::time::sleep_until(begun + Duration::from_millis(4_999)).await;
            assert_eq!(world.replies().len(), 3, "before the deadline");
            tokio::time::sleep_until(begun + Duration::from_millis(5_001)).await;
            assert_eq!(world.replies()[3], reply);
            session.await.unwrap();
        });
        if let Some(envelope) = world.lock().envelopes.first() {
            assert_eq!(envelope.accounts, accounts);
        } else {
            assert_eq!(accounts, []);
            assert_eq!(world.replies()[4], "250 2.0.0");
        }
    }
}
