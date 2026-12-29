//! What is checked, for which names, and what the store is told.

use proptest::collection::vec;
use proptest::prelude::*;

use super::*;
use crate::session::tests::log;

fn dkim(results: &Results) -> Vec<DkimResult> {
    results.dkim.iter().map(|dkim| dkim.result).collect()
}

#[test]
fn a_signed_message_passes_and_the_store_hears_it() {
    let dns = football();
    let edge = Edge::new(&dns);
    let replies = edge.run(send(&OPEN, &signed()));
    assert_eq!(replies[1..], ACCEPTED);
    let results = edge.results();
    assert_eq!(results.spf.result, SpfResult::Pass);
    assert_eq!(results.spf.domain.as_str(), "football.example.com");
    assert_eq!(dkim(&results), [DkimResult::Pass; 2]);
    assert_eq!(results.arc, Chain::None);
    assert_eq!(results.dmarc.result, DmarcResult::Pass);
    assert!(results.dmarc.spf_aligned && results.dmarc.dkim_aligned);
    assert_eq!(results.used.queries, 5);
    assert_eq!(dns.asked().len(), 5);
    let stored = signed().as_bytes().escape_ascii().to_string();
    assert_eq!(edge.world.seen(), [Seen::Begin, Seen::Stored(stored)]);
    let world = edge.world.lock();
    assert_eq!(world.envelopes[0].sender, b"a@football.example.com");
    assert_eq!(world.envelopes[0].recipients, [b"b@example.com"]);
}

/// The client has the greeting and the reply to `EHLO`, and nothing yet for its `MAIL`.
#[test]
fn spf_is_asked_for_before_the_250_of_mail() {
    let dns = FakeDns {
        late: Duration::from_secs(1),
        ..football()
    };
    let edge = Edge::new(&dns);
    edge.run(lines(&OPEN[..2]));
    assert_eq!(dns.asked(), SPF);
    assert_eq!(*dns.replies.lock().unwrap(), [2, 2]);
    assert_eq!(edge.world.replies().last().unwrap(), "250 2.1.0");
}

/// The other checks wait for the end of the message.
#[test]
fn an_abandoned_message_is_not_checked_further() {
    let dns = football();
    let edge = Edge::new(&dns);
    let mut flights = lines(&OPEN);
    let chunk = format!("BDAT {}\r\n{}", signed().len(), signed());
    flights.push(flight(1, chunk));
    flights.extend(lines(&["RSET"]));
    edge.run(flights);
    assert_eq!(dns.asked(), SPF);
    assert_eq!(edge.told(), []);
}

#[test]
fn a_message_above_the_size_limit_is_not_checked_further() {
    let dns = football();
    let edge = Edge::new(&dns);
    let mut message = signed();
    message.push_str(
        &format!("{}\r\n", "a".repeat(998)).repeat(crate::envelope::MESSAGE_BYTES / 1_000),
    );
    let replies = edge.run(send(&OPEN, &message));
    assert_eq!(replies.last().unwrap(), "552 5.3.4");
    assert_eq!(dns.asked(), SPF);
    assert_eq!(edge.told(), []);
}

/// Nothing is refused for its results (ruling 1).
#[test]
fn failures_are_told_and_refuse_nothing() {
    let mut dns = football();
    dns.set(
        "mail.football.example.com",
        Say::A([198, 51, 100, 1].into()),
    );
    let edge = Edge::new(&dns);
    let forged = signed().replace("dinner", "supper");
    let replies = edge.run(send(&OPEN, &forged));
    assert_eq!(replies[1..], ACCEPTED);
    let results = edge.results();
    assert_eq!(results.spf.result, SpfResult::Fail);
    assert_eq!(dkim(&results), [DkimResult::Fail; 2]);
    assert_eq!(results.dmarc.result, DmarcResult::Fail);
    assert_eq!(results.dmarc.in_effect, Some(Policy::Reject));

    let mut dns = football();
    for (_, say) in &mut dns.zone {
        *say = Say::Broken;
    }
    let edge = Edge::new(&dns);
    let replies = edge.run(send(&OPEN, &signed()));
    assert_eq!(replies[1..], ACCEPTED);
    let results = edge.results();
    assert_eq!(results.spf.result, SpfResult::TempError);
    assert_eq!(dkim(&results), [DkimResult::TempError; 2]);
    assert_eq!(results.dmarc.result, DmarcResult::TempError);
}

/// The macros show what SPF was given.
#[test]
fn spf_gets_the_last_hello_and_the_peer() {
    let text = "v=spf1 exists:%{h}.%{i}.example.com -all";
    let dns = FakeDns {
        zone: vec![("football.example.com", Say::Txt(text.into()))],
        ..FakeDns::default()
    };
    let edge = Edge::new(&dns);
    edge.run(lines(&[
        "EHLO first.example",
        "HELO second.example",
        OPEN[1],
    ]));
    assert_eq!(
        dns.asked(),
        [
            "TXT football.example.com",
            "A second.example.192.0.2.1.example.com",
        ]
    );
}

#[test]
fn the_empty_sender_is_checked_by_the_hello_name() {
    let dns = football();
    let edge = Edge::new(&dns);
    edge.run(send(
        &["EHLO football.example.com", "MAIL FROM:<>", OPEN[2]],
        &signed(),
    ));
    let spf = edge.results().spf;
    assert_eq!(spf.result, SpfResult::Pass);
    assert_eq!(spf.domain.as_str(), "football.example.com");
}

/// Ruling 5. The good `MAIL` before it leaves nothing behind.
#[test]
fn a_name_that_is_not_utf_8_is_not_checked() {
    let message = |hello: &[u8], sender: &[u8]| {
        let mut flights = lines(&[OPEN[0], OPEN[1], "RSET"]);
        flights.push(flight(1, [b"EHLO ", hello, b"\r\n"].concat()));
        flights.push(flight(1, [b"MAIL FROM:<", sender, b">\r\n"].concat()));
        flights.extend(send(&OPEN[2..], &signed()));
        flights
    };
    for (hello, sender) in [
        (&b"client.example"[..], &b"a\xff@football.example.com"[..]),
        (b"client\xff.example", b"a@football.example.com"),
        (b"client\xff.example", b""),
    ] {
        let dns = football();
        let edge = Edge::new(&dns);
        let replies = edge.run(message(hello, sender));
        assert_eq!(replies[4..], ACCEPTED);
        assert_eq!(edge.told(), [Authentication::NotChecked]);
        assert_eq!(dns.asked(), SPF, "those of the good `MAIL`");
    }
}

/// Ruling 10: each message has the result of its own `MAIL`.
#[test]
fn the_result_of_an_abandoned_mail_is_not_used() {
    for abandon in ["RSET", "EHLO client.example"] {
        let dns = football();
        let edge = Edge::new(&dns);
        let mut flights = lines(&[OPEN[0], OPEN[1], abandon, "MAIL FROM:<a@other.example>"]);
        flights.extend(send(&OPEN[2..], &signed()));
        flights.extend(send(&OPEN[1..], &signed()));
        edge.run(flights);
        let told = edge.told();
        let spf = told.iter().map(|told| match told {
            Authentication::Checked(results) => &results.spf,
            Authentication::NotChecked => panic!("not checked"),
        });
        let spf: Vec<_> = spf.map(|spf| (spf.domain.as_str(), spf.result)).collect();
        assert_eq!(
            spf,
            [
                ("other.example", SpfResult::None),
                ("football.example.com", SpfResult::Pass)
            ]
        );
    }
}

/// The library has a clock of its own, so the signature is one that expires in 2096.
#[test]
fn the_time_is_the_callers() {
    let message = signed().replace("s=test; ", "s=test; x=4000000000; ");
    assert!(message.contains("x=4000000000"));
    let late: fn() -> u64 = || 4_000_000_000;
    let early: fn() -> u64 = || 3_999_999_999;
    for (now, asked) in [(early, true), (late, false)] {
        let dns = football();
        let mut edge = Edge::new(&dns);
        edge.now = now;
        edge.run(send(&OPEN, &message));
        let key = "TXT test._domainkey.football.example.com".to_owned();
        assert_eq!(dns.asked().contains(&key), asked);
    }
}

/// The sender, the `EHLO` name, a DNS answer and names in the message are marked.
#[test]
fn inv_7_nothing_that_is_checked_is_in_the_log() {
    log::install();
    let dns = FakeDns {
        zone: vec![
            ("canary.example", Say::Txt("v=spf1 a:canary -all".into())),
            (
                "canary._domainkey.canary.example",
                Say::Txt("canary".into()),
            ),
        ],
        ..FakeDns::default()
    };
    let edge = Edge::new(&dns);
    let message = signed()
        .replace("football.example.com", "canary.example")
        .replace("brisbane", "canary");
    let commands = [
        "EHLO canary.example",
        "MAIL FROM:<canary@canary.example>",
        OPEN[2],
    ];
    edge.run(send(&commands, &message));
    assert_eq!(edge.results().spf.domain.as_str(), "canary.example");
    assert!(
        dns.asked()
            .contains(&"TXT canary._domainkey.canary.example".into())
    );
    assert!(!format!("{:?}", edge.told()).contains("canary"));
    let output = log::output();
    assert!(output.contains("session ended"));
    assert!(!output.contains("canary"), "{output}");
}

/// Whoever drops the session at any question: the store never hears the end of the message.
#[test]
fn a_session_dropped_at_any_question_ends_no_message() {
    for question in 0..5 {
        let dns = FakeDns {
            hangs_at: Some(question),
            ..football()
        };
        let edge = Edge::new(&dns);
        let script = Script::new(&edge.world, send(&OPEN, &signed()));
        paused(async {
            let hour = Duration::from_hours(1);
            let dropped = tokio::time::timeout(hour, edge.serve(script)).await;
            assert!(dropped.is_err(), "question {question}");
        });
        assert_eq!(dns.asked().len(), question + 1);
        assert_eq!(edge.told(), []);
        assert_eq!(edge.world.stored(), 0);
        let begun = edge.world.seen().contains(&Seen::Begin);
        assert_eq!(begun, question >= SPF.len());
    }
}

proptest! {
    #[test]
    fn the_same_message_in_any_pieces(cuts in vec(1_usize..200, 1..20), chunk in 0_usize..1088) {
        let message = signed();
        let whole_dns = football();
 let whole = Edge::new(&whole_dns);
        whole.run(send(&OPEN, &message));

        let cut_dns = football();
 let cut = Edge::new(&cut_dns);
        let script = Script::new(&cut.world, send(&OPEN, &message)).cut(&cuts);
        paused(cut.serve(script));
        prop_assert_eq!(cut.told(), whole.told());

        let chunks_dns = football();
 let chunks = Edge::new(&chunks_dns);
        let (first, second) = message.split_at(chunk);
        let mut flights = lines(&OPEN);
        flights.push(flight(1, format!("BDAT {}\r\n{first}", first.len())));
        flights.push(flight(1, format!("BDAT {} LAST\r\n{second}", second.len())));
        chunks.run(flights);
        prop_assert_eq!(chunks.told(), whole.told());
        prop_assert_eq!(whole.results().spf.result, SpfResult::Pass);
    }
}
