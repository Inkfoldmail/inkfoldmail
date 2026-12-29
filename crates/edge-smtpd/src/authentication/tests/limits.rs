//! Each limit stops a check, says so, and refuses no message.

use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::time::{Instant, sleep, timeout};

use super::*;

/// The results of [`signed`] under `limits`. The message is stored whatever they say.
fn under(limits: Limits, dns: &FakeDns) -> Results {
    let mut edge = Edge::new(dns);
    edge.limits = limits;
    let replies = edge.run(send(&OPEN, &signed()));
    assert_eq!(replies[1..], ACCEPTED);
    edge.results()
}

fn stops(results: &Results) -> (SpfResult, DkimResult, DmarcResult) {
    let last = results.dkim.last().unwrap();
    (results.spf.result, last.result, results.dmarc.result)
}

fn all(stop: Stop) -> (SpfResult, DkimResult, DmarcResult) {
    (
        SpfResult::Stopped(stop),
        DkimResult::Stopped(stop),
        DmarcResult::Stopped(stop),
    )
}

/// SPF is over by the time the message comes.
fn after_mail(stop: Stop) -> (SpfResult, DkimResult, DmarcResult) {
    (SpfResult::Pass, all(stop).1, all(stop).2)
}

const PASS: (SpfResult, DkimResult, DmarcResult) =
    (SpfResult::Pass, DkimResult::Pass, DmarcResult::Pass);

#[test]
fn inv_5_each_limit_is_the_callers_and_stops_there() {
    let block = signed().split_once("\r\n\r\n").unwrap().0.len() + 4;
    let used = under(LIMITS, &football());
    let used = used.used;
    assert_eq!((used.queries, used.signatures), (5, 2));
    assert_eq!(used.header_bytes, block);

    // Just enough of everything, and the clock moves a second at each question.
    let enough = Limits {
        queries: used.queries,
        signatures: used.signatures,
        query_time: Duration::from_millis(7),
        total_time: Duration::from_secs(5),
        answer_bytes: used.answer_bytes,
        answer_records: 1,
        all_answers: used.all_answers,
        header_bytes: used.header_bytes,
        from_bytes: used.from_bytes,
    };
    let slow = || FakeDns {
        step: 1_000,
        ..football()
    };
    let dns = slow();
    let results = under(enough, &dns);
    assert_eq!(stops(&results), PASS);
    let times = dns.times.lock().unwrap().clone();
    assert_eq!(times, [enough.query_time; 5], "the resolver keeps to it");

    let queries = Limits {
        queries: 0,
        ..enough
    };
    let total_time = Limits {
        total_time: Duration::ZERO,
        ..enough
    };
    let answer_records = Limits {
        answer_records: 0,
        ..enough
    };
    let answer_bytes = Limits {
        answer_bytes: 10,
        ..enough
    };
    let header_bytes = Limits {
        header_bytes: block - 1,
        ..enough
    };
    let from_bytes = Limits {
        from_bytes: used.from_bytes - 1,
        ..enough
    };
    for (limits, expected) in [
        (queries, all(Stop::Queries)),
        (total_time, all(Stop::Time)),
        (answer_records, all(Stop::AnswerSize)),
        (answer_bytes, all(Stop::AnswerSize)),
        (header_bytes, after_mail(Stop::HeaderBytes)),
        (from_bytes, after_mail(Stop::FromBytes)),
    ] {
        assert_eq!(stops(&under(limits, &slow())), expected);
    }

    // The first signature passes, so DMARC does.
    let results = under(
        Limits {
            signatures: 1,
            ..enough
        },
        &slow(),
    );
    let stopped = DkimResult::Stopped(Stop::Signatures);
    assert_eq!(
        stops(&results),
        (SpfResult::Pass, stopped, DmarcResult::Pass)
    );

    // One question or one second less, and only the last question goes without an answer.
    let results = under(
        Limits {
            queries: 4,
            ..enough
        },
        &slow(),
    );
    assert_eq!(results.dmarc.result, DmarcResult::Stopped(Stop::Queries));
    let four = Duration::from_secs(4);
    let results = under(
        Limits {
            total_time: four,
            ..enough
        },
        &slow(),
    );
    assert_eq!(results.dmarc.result, DmarcResult::Stopped(Stop::Time));
}

/// The block has no end: it is counted while it comes, and all of it reaches the store.
#[test]
fn inv_5_a_header_block_that_does_not_end() {
    let dns = football();
    let mut edge = Edge::new(&dns);
    edge.limits.header_bytes = 1_000;
    let message = "X: a\r\n".repeat(100_000);
    let replies = edge.run(send(&OPEN, &message));
    assert_eq!(replies[1..], ACCEPTED);
    assert_eq!(stops(&edge.results()), after_mail(Stop::HeaderBytes));
    assert_eq!(edge.world.lock().lengths, [message.len()]);
    assert_eq!(dns.asked(), SPF);
}

/// OP-21: `MAIL` and `RSET` in turn never reach the limit of three messages.
#[test]
fn inv_5_mail_and_rset_in_turn_stay_under_the_budget_of_the_session() {
    let dns = football();
    let mut edge = Edge::new(&dns);
    edge.limits.queries = 5;
    let mut flights = lines(&OPEN[..1]);
    for _ in 0..50 {
        flights.extend(lines(&[OPEN[1], "RSET"]));
    }
    flights.extend(send(&OPEN[1..], &signed()));
    let replies = edge.run(flights);
    assert_eq!(dns.asked().len(), 15, "three times five");
    // No reply shows it, and every check of the message stops.
    let turns = replies[1..].chunks(2).take(50);
    for turn in turns {
        assert_eq!(turn, ["250 2.1.0", "250 2.0.0"]);
    }
    assert_eq!(replies[101..], ACCEPTED);
    let results = edge.results();
    assert_eq!(stops(&results), all(Stop::Queries));
    assert_eq!(results.used.queries, 0);
}

/// The questions after `DATA` are the session's too, and those of `MAIL` count once.
#[test]
fn inv_5_the_questions_of_a_message_count_for_the_session() {
    let dns = football();
    let mut edge = Edge::new(&dns);
    edge.limits.queries = 5;
    let mut flights = send(&OPEN, &signed());
    flights.extend(send(&OPEN[1..], &signed()));
    // Two more at `MAIL` leave three for the last message.
    flights.extend(lines(&[OPEN[1], "RSET"]));
    flights.extend(send(&OPEN[1..], &signed()));
    edge.run(flights);
    assert_eq!(dns.asked().len(), 15);
    let told = edge.told();
    let results = told.iter().map(|told| match told {
        Authentication::Checked(results) => (stops(results).0, stops(results).2),
        Authentication::NotChecked => panic!("not checked"),
    });
    let stopped = DmarcResult::Stopped(Stop::Queries);
    assert_eq!(
        results.collect::<Vec<_>>(),
        [
            (SpfResult::Pass, DmarcResult::Pass),
            (SpfResult::Pass, DmarcResult::Pass),
            (SpfResult::Pass, stopped),
        ]
    );
}

/// As with the questions: the time of the checks after `DATA` is the session's too, and that of `MAIL` counts once.
#[test]
fn inv_5_the_time_of_a_message_counts_for_the_session() {
    // Each question takes a second, so this is the test above with seconds.
    let dns = FakeDns {
        step: 1_000,
        ..football()
    };
    let mut edge = Edge::new(&dns);
    edge.limits.total_time = Duration::from_secs(5);
    let mut flights = send(&OPEN, &signed());
    flights.extend(send(&OPEN[1..], &signed()));
    flights.extend(lines(&[OPEN[1], "RSET"]));
    flights.extend(send(&OPEN[1..], &signed()));
    edge.run(flights);
    assert_eq!(dns.asked().len(), 15);
    let told = edge.told();
    let results = told.iter().map(|told| match told {
        Authentication::Checked(results) => (stops(results).0, stops(results).2),
        Authentication::NotChecked => panic!("not checked"),
    });
    assert_eq!(
        results.collect::<Vec<_>>(),
        [
            (SpfResult::Pass, DmarcResult::Pass),
            (SpfResult::Pass, DmarcResult::Pass),
            (SpfResult::Pass, DmarcResult::Stopped(Stop::Time)),
        ]
    );
}

/// How long the checks hold a session that got one packet with this many `MAIL`, and what they asked. The name
/// server is the sender's own, and answers just before the resolver gives up.
async fn held_by_one_packet(mails: usize, client_goes: bool) -> (Duration, usize) {
    let late = Duration::from_millis(4_900);
    let spf = "v=spf1 a:a.example a:b.example a:c.example -all";
    let dns = FakeDns {
        zone: vec![("b.example", Say::Txt(spf.into()))],
        step: 4_900,
        late,
        ..FakeDns::default()
    };
    let edge = Edge::new(&dns);
    let (mut client, server) = duplex(1 << 16);
    let packet = "EHLO a\r\n".to_owned() + &"MAIL FROM:<a@b.example>\r\nRSET\r\n".repeat(mails);
    client.write_all(packet.as_bytes()).await.unwrap();
    let started = Instant::now();
    let settings = settings();
    let mut layer = edge.layer();
    let mut recipients = FakeRecipients(edge.world.clone());
    let mut no_tls = NoTls(PhantomData);
    let session = serve(
        &settings,
        PEER,
        server,
        &mut recipients,
        &mut layer,
        &mut no_tls,
    );
    let answered = async {
        if client_goes {
            while dns.asked().is_empty() {
                sleep(Duration::from_millis(1)).await;
            }
            drop(client);
            return std::future::pending().await;
        }
        let mut got = Vec::new();
        let last = b"250 2.1.0\r\n250 2.0.0\r\n".repeat(mails);
        while !got.ends_with(&last) {
            got.push(client.read_u8().await.unwrap());
        }
    };
    // Whichever comes first: the session ends, or the client has every reply.
    let (mut session, mut answered) = (std::pin::pin!(session), std::pin::pin!(answered));
    std::future::poll_fn(|context| {
        let over = session.as_mut().poll(context).is_ready();
        if over || answered.as_mut().poll(context).is_ready() {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    })
    .await;
    (started.elapsed(), dns.asked().len())
}

/// The packets of the review of T12b1: 39, 3,015 and 20,034 bytes. Without a budget of time the last one held the
/// place for 75 minutes.
#[test]
fn inv_5_one_packet_does_not_hold_a_place_for_long() {
    let most = 3 * LIMITS.total_time + LIMITS.query_time;
    for client_goes in [false, true] {
        for mails in [1, 97, 646] {
            let held = held_by_one_packet(mails, client_goes);
            let held = paused(async { timeout(Duration::from_hours(3), held).await.unwrap() });
            println!("{mails} MAIL, client goes: {client_goes}: {held:?}");
            assert!(held.0 <= most, "{mails} {client_goes} {held:?}");
            assert_eq!(held.1, if mails == 1 { 4 } else { 13 });
        }
    }
}

/// The edge's own number, from both sides: a copy of it in a test would not notice a change.
#[test]
fn inv_5_all_answers_of_a_message_are_bounded_at_65_536() {
    // The data, 96 for the record, and 96 for each of its spaces.
    let record = |weight: usize| {
        let own = "v=spf1 ip4:192.0.2.1 x=";
        let room = weight - own.len() - 3 * 96;
        own.to_owned() + &"z".repeat(room % 98) + &" a".repeat(room / 98)
    };
    for (weight, result) in [
        // Ordinary mail at its largest (`plan/status/T10c.md`).
        (47_736, SpfResult::Pass),
        (65_536, SpfResult::Pass),
        (65_537, SpfResult::Stopped(Stop::AnswerSize)),
    ] {
        let mut dns = football();
        dns.set("football.example.com", Say::Txt(record(weight)));
        assert_eq!(under(LIMITS, &dns).spf.result, result, "{weight}");
    }
}
