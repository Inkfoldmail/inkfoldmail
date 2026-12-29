//! The budget (INV-5): each limit just met and just missed, and what a stop does.

use super::*;

/// Its `-ptr` matches when all goes well. To the library a failed lookup is "no match", and the rest
/// passes.
fn ptr_zone() -> FakeDns {
    FakeDns::new([
        ("bounce.example", txt("v=spf1 -ptr +all")),
        (
            "1.2.0.192.in-addr.arpa",
            Reply::Ptr("h.bounce.example".into()),
        ),
        ("h.bounce.example", a(CLIENT)),
    ])
}

fn ptr_spf(dns: &FakeDns, limits: Limits) -> SpfResult {
    spf(dns, CLIENT, "mx.example", "joe@bounce.example", limits).result
}

#[test]
fn inv_5_a_ptr_record_stopped_at_any_query_never_passes() {
    assert_eq!(
        ptr_spf(&ptr_zone(), Limits { queries: 3, ..WIDE }),
        SpfResult::Fail
    );
    for (query, time) in [(0, 0), (1, 10), (2, 20)] {
        let got = ptr_spf(
            &ptr_zone(),
            Limits {
                queries: query,
                ..WIDE
            },
        );
        assert_eq!(got, SpfResult::Stopped(Stop::Queries), "{query}");
        let mut dns = ptr_zone();
        dns.zone[query].1 = Reply::Silent;
        assert_eq!(
            ptr_spf(&dns, WIDE),
            SpfResult::Stopped(Stop::NoAnswer),
            "{query}"
        );
        let dns = FakeDns {
            delay: 10,
            ..ptr_zone()
        };
        let total_time = Duration::from_millis(time);
        let got = ptr_spf(&dns, Limits { total_time, ..WIDE });
        assert_eq!(got, SpfResult::Stopped(Stop::Time), "{query}");
    }
}

#[test]
fn inv_5_queries() {
    // SPF asks one, DKIM one, and the walk one for each of two labels.
    let run =
        |dns: &FakeDns, queries| check_with(dns, signed().as_bytes(), Limits { queries, ..WIDE });
    let results = run(&bank(), 4);
    assert_eq!(
        (results.dmarc.result, results.used.queries),
        (DmarcResult::Pass, 4)
    );
    let dns = bank();
    let results = run(&dns, 3);
    assert_eq!(results.dkim[0].result, DkimResult::Pass);
    assert_eq!(results.dmarc.result, DmarcResult::Stopped(Stop::Queries));
    assert_eq!((results.used.queries, dns.asked().len()), (3, 3));
    let results = run(&bank(), 1);
    assert_eq!(results.dkim[0].result, DkimResult::Stopped(Stop::Queries));
    let written = header(&results);
    assert_eq!(suites::word(&written, "dkim"), "permerror");
    assert_eq!(suites::word(&written, "dmarc"), "permerror");
}

#[test]
fn inv_5_time_for_one_query() {
    let run = |delay| {
        let limits = Limits {
            query_time: Duration::from_millis(100),
            ..WIDE
        };
        check_with(&FakeDns { delay, ..bank() }, signed().as_bytes(), limits)
    };
    assert_eq!(run(100).dmarc.result, DmarcResult::Pass);
    let results = run(101);
    assert_eq!(results.spf.result, SpfResult::Stopped(Stop::NoAnswer));
    assert_eq!(results.dkim[0].result, DkimResult::Stopped(Stop::NoAnswer));
    assert_eq!(results.dmarc.result, DmarcResult::Stopped(Stop::NoAnswer));
    for method in ["spf", "dkim", "dmarc"] {
        assert_eq!(suites::word(&header(&results), method), "temperror");
    }
}

#[test]
fn inv_5_time_for_all_checks() {
    // Four queries of 10 ms: the last starts at 30 ms.
    for (total, dmarc) in [
        (31, DmarcResult::Pass),
        (30, DmarcResult::Stopped(Stop::Time)),
    ] {
        let dns = FakeDns {
            delay: 10,
            ..bank()
        };
        let limits = Limits {
            total_time: Duration::from_millis(total),
            ..WIDE
        };
        let results = check_with(&dns, signed().as_bytes(), limits);
        assert_eq!(
            (results.dkim[0].result, results.dmarc.result),
            (DkimResult::Pass, dmarc)
        );
        // It overshoots by one query at most.
        assert!(results.used.time < limits.total_time + Duration::from_millis(10));
    }
}

#[test]
fn the_time_in_which_the_message_arrives_does_not_count() {
    let dns = FakeDns {
        delay: 10,
        ..bank()
    };
    let checker = Checker::new(&dns, &dns).unwrap();
    let limits = Limits {
        total_time: Duration::from_millis(50),
        ..WIDE
    };
    let first = wait(checker.check_envelope(envelope(CLIENT, "mx.example", ""), limits));
    assert_eq!(
        (first.used().time, first.used().queries),
        (Duration::from_millis(10), 1)
    );
    let mut second = checker.start_message(first, NOW);
    second.write(signed().as_bytes());
    dns.clock.fetch_add(1_000_000, Ordering::Relaxed);
    let results = wait(second.finish());
    assert_eq!(results.dmarc.result, DmarcResult::Pass);
    assert_eq!(results.used.time, Duration::from_millis(40));
}

#[test]
fn inv_5_bytes_and_records_of_an_answer() {
    let largest = ED25519_RECORD.len();
    let run = |dns: &FakeDns, answer_bytes, answer_records| {
        let limits = Limits {
            answer_bytes,
            answer_records,
            ..WIDE
        };
        check_with(dns, signed().as_bytes(), limits)
    };
    let results = run(&bank(), largest, 1);
    assert_eq!(
        (results.dmarc.result, results.used.answer_bytes),
        (DmarcResult::Pass, largest)
    );
    let results = run(&bank(), largest - 1, 1);
    assert_eq!(
        results.dkim[0].result,
        DkimResult::Stopped(Stop::AnswerSize)
    );
    assert!(results.used.answer_bytes < largest);
    assert_eq!(suites::word(&header(&results), "dkim"), "permerror");

    let mut dns = bank();
    dns.zone
        .push(("s._domainkey.bank.example".into(), txt("junk")));
    let results = run(&dns, 1000, 2);
    assert_eq!(
        (results.dkim[0].result, results.used.answer_records),
        (DkimResult::Pass, 2)
    );
    let results = run(&dns, 1000, 1);
    assert_eq!(
        results.dkim[0].result,
        DkimResult::Stopped(Stop::AnswerSize)
    );
}

#[test]
fn inv_5_every_type_of_answer_is_weighed() {
    let weights = [
        (Records::A(vec![[1, 1, 1, 1].into(); 3]), 12),
        (Records::Aaaa(vec![[0u8; 16].into(); 3]), 48),
        (Records::Mx(vec![(1, "abc".into()); 2]), 10),
        (Records::Ptr(vec!["abc".into(); 2]), 6),
        (Records::Txt(vec![b"abc".to_vec(); 2]), 6),
    ];
    for (records, bytes) in weights {
        assert_eq!(records.bytes(), bytes);
    }
    let dns = FakeDns::new([
        ("bounce.example", txt("v=spf1 mx -all")),
        ("bounce.example", Reply::Mx(1, "x".repeat(58))),
    ]);
    assert_eq!(
        ptr_spf(
            &dns,
            Limits {
                answer_bytes: 60,
                ..WIDE
            }
        ),
        SpfResult::Fail
    );
    let got = ptr_spf(
        &dns,
        Limits {
            answer_bytes: 59,
            ..WIDE
        },
    );
    assert_eq!(got, SpfResult::Stopped(Stop::AnswerSize));
}

#[test]
fn a_largest_answer_with_junk_in_it_is_read() {
    let mut dns = bank();
    for number in 0..200 {
        let junk = format!("{number}{}", "=;".repeat(100));
        dns.zone.push(("_dmarc.bank.example".into(), txt(&junk)));
    }
    let size = 200 * 200 + 490 + "v=DMARC1; p=reject".len();
    let run = |answer_bytes| {
        let limits = Limits {
            answer_bytes,
            answer_records: 201,
            ..WIDE
        };
        check_with(&dns, signed().as_bytes(), limits).dmarc.result
    };
    assert_eq!(run(size), DmarcResult::Pass);
    assert_eq!(run(size - 1), DmarcResult::Stopped(Stop::AnswerSize));
}

#[test]
fn inv_5_header_bytes() {
    let message = signed();
    let size = message.find("\r\n\r\n").unwrap() + 4;
    for piece in [message.len(), 1] {
        let run = |header_bytes| {
            let dns = bank();
            let checker = Checker::new(&dns, &dns).unwrap();
            let limits = Limits {
                header_bytes,
                ..WIDE
            };
            let first = wait(checker.check_envelope(envelope(CLIENT, "x", ""), limits));
            let mut check = checker.start_message(first, NOW);
            message
                .as_bytes()
                .chunks(piece)
                .for_each(|piece| check.write(piece));
            wait(check.finish())
        };
        let results = run(size);
        assert_eq!(
            (results.dmarc.result, results.used.header_bytes),
            (DmarcResult::Pass, size)
        );
        let results = run(size - 1);
        let stop = Stop::HeaderBytes;
        assert_eq!(results.dkim[0].result, DkimResult::Stopped(stop));
        assert_eq!(results.arc, crate::Arc::Stopped(stop));
        assert_eq!(results.dmarc.result, DmarcResult::Stopped(stop));
        assert_eq!(suites::word(&header(&results), "dmarc"), "permerror");
    }
}

#[test]
fn inv_5_from_bytes() {
    let size = "From: Joe <joe@bank.example>\r\n".len();
    let run = |from_bytes| check_with(&bank(), signed().as_bytes(), Limits { from_bytes, ..WIDE });
    let results = run(size);
    assert_eq!(
        (results.dmarc.result, results.used.from_bytes),
        (DmarcResult::Pass, size)
    );
    let results = run(size - 1);
    assert_eq!(results.dmarc.result, DmarcResult::Stopped(Stop::FromBytes));
    assert_eq!(results.dkim[0].result, DkimResult::Stopped(Stop::FromBytes));
    assert_eq!(results.arc, crate::Arc::Stopped(Stop::FromBytes));
}

#[test]
fn inv_5_signatures() {
    let good = sign("bank.example", PLAIN);
    let bad = "DKIM-Signature: junk\r\n";
    let run = |fields: String, signatures| {
        check_with(
            &bank(),
            (fields + PLAIN).as_bytes(),
            Limits { signatures, ..WIDE },
        )
    };
    let last = DkimResult::Stopped(Stop::Signatures);
    // Far more fields than the limit, the good one first and last.
    let results = run(good.clone() + &bad.repeat(5000), 5);
    assert_eq!(results.dkim.len(), 6);
    assert_eq!(
        (results.dkim[0].result, results.dkim[5].result),
        (DkimResult::Pass, last)
    );
    assert_eq!(
        (results.dmarc.result, results.used.signatures),
        (DmarcResult::Pass, 5)
    );
    let results = run(bad.repeat(5000) + &good, 5);
    assert_eq!((results.dkim.len(), results.dkim[5].result), (6, last));
    assert_eq!(results.dmarc.result, DmarcResult::Stopped(Stop::Signatures));
    assert_eq!(suites::word(&header(&results), "dmarc"), "permerror");
    // Just at the limit, and just over.
    let results = run(bad.repeat(4) + &good, 5);
    assert_eq!(
        (results.dkim.len(), results.dmarc.result),
        (5, DmarcResult::Pass)
    );
    let results = run(bad.repeat(5) + &good, 5);
    assert_eq!(results.dmarc.result, DmarcResult::Stopped(Stop::Signatures));
    // The library stops after 16 without a word.
    let results = run(good.repeat(16), 100);
    assert!(results.dkim.len() == 16 && results.dkim.iter().all(|d| d.result == DkimResult::Pass));
    let results = run(good.repeat(17), 100);
    assert_eq!((results.dkim.len(), results.dkim[16].result), (17, last));
    // None at all.
    let results = run(good, 0);
    assert_eq!((results.dkim.len(), results.dkim[0].result), (1, last));
}

#[test]
fn inv_5_an_arc_chain_takes_what_the_signatures_leave() {
    let (dns, message) = suites::arc_chain();
    let run = |message: &str, signatures| {
        check_with(&dns, message.as_bytes(), Limits { signatures, ..WIDE })
    };
    let results = run(&message, 2);
    assert_eq!(
        (results.arc, results.used.signatures),
        (crate::Arc::Pass, 2)
    );
    assert_eq!(run(&message, 1).arc, crate::Arc::Stopped(Stop::Signatures));
    let more = "DKIM-Signature: junk\r\n".to_owned() + &message;
    assert_eq!(run(&more, 3).arc, crate::Arc::Pass);
    assert_eq!(run(&more, 2).arc, crate::Arc::Stopped(Stop::Signatures));
}

#[test]
fn a_stopped_check_does_not_undo_a_finished_aligned_pass() {
    let stopped = DmarcResult::Stopped(Stop::NoAnswer);
    // SPF for the author's domain is stopped, and the signature passes.
    let mut dns = bank();
    dns.zone.push(("bank.example".into(), Reply::Silent));
    let results = check_from(&dns, "x@bank.example", signed().as_bytes(), WIDE);
    assert_eq!(results.spf.result, SpfResult::Stopped(Stop::NoAnswer));
    assert_eq!(results.dmarc.result, DmarcResult::Pass);
    // Without the signature nothing passes, and it is not a plain fail.
    let results = check_from(&dns, "x@bank.example", PLAIN.as_bytes(), WIDE);
    assert_eq!(results.dmarc.result, stopped);
    // A stopped check that could not have aligned changes nothing.
    dns.zone.push(("bounce.example".into(), Reply::Silent));
    assert_eq!(
        check(&dns, PLAIN.as_bytes()).dmarc.result,
        DmarcResult::Fail
    );
    // The signature of the author's domain is stopped, or its key fails for now.
    for (reply, want) in [(Reply::Silent, stopped), (SERVFAIL, DmarcResult::TempError)] {
        let mut dns = bank();
        dns.zone[0].1 = reply;
        assert_eq!(check(&dns, signed().as_bytes()).dmarc.result, want);
    }
}

#[test]
fn a_call_dropped_at_any_query_leaves_the_checker_usable() {
    let message = signed();
    for hangs_at in 0..4 {
        let dns = FakeDns {
            hangs_at: Some(hangs_at),
            ..bank()
        };
        let checker = Checker::new(&dns, &dns).unwrap();
        let run = async || {
            let first = checker
                .check_envelope(envelope(CLIENT, "x", "a@b.example"), WIDE)
                .await;
            let mut second = checker.start_message(first, NOW);
            second.write(message.as_bytes());
            second.finish().await
        };
        {
            let mut dropped = pin!(run());
            let poll = dropped
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()));
            assert!(poll.is_pending());
        }
        assert_eq!(dns.asked().len(), hangs_at + 1);
        // Only that one question hangs, so the next run gets through.
        assert_eq!(wait(run()).dmarc.result, DmarcResult::Pass);
    }
}

/// A slip in the loop, or a check that wants another name in each pass, must not run for ever.
#[test]
fn inv_5_the_replay_loop_ends_by_itself() {
    use crate::seam::{Dns, Expect};
    use mail_auth::{ResolverCache, TxtRecord};
    let dns = FakeDns::default();
    let checker = Checker::new(&dns, &dns).unwrap();
    let client = CLIENT.parse().unwrap();
    let limits = Limits {
        queries: 5000,
        ..WIDE
    };
    let run = |last: usize| {
        let pass = std::cell::Cell::new(0);
        let ended = wait(
            checker.replay(&mut Dns::new(limits), Expect::Dmarc, client, |seam| {
                let number = pass.get().min(last);
                pass.set(pass.get() + 1);
                assert!(pass.get() < 5000, "no end");
                let _: Option<TxtRecord> = seam.get::<str>(&format!("n{number}."));
                Some(())
            }),
        );
        ended.err()
    };
    // Pass 256 finds nothing missing, for the 255 before it asked for a name each.
    assert_eq!(run(254), None);
    assert_eq!(run(255), Some(Stop::Internal));
    assert_eq!(run(usize::MAX), Some(Stop::Internal));
}
