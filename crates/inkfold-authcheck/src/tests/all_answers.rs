//! The one bound for all DNS answers of a message (INV-5, card T10c).

use super::*;
use std::fmt::Write as _;

/// SPF for `bounce.example`, with this bound, and what it used.
fn mail(dns: &FakeDns, client: &str, all_answers: usize) -> (SpfResult, Used) {
    let checker = Checker::new(dns, dns).unwrap();
    let limits = Limits {
        all_answers,
        ..WIDE
    };
    let envelope = envelope(client, "mx.example", "joe@bounce.example");
    let first = wait(checker.check_envelope(envelope, limits));
    (first.spf().result, first.used())
}

const TOO_LARGE: SpfResult = SpfResult::Stopped(Stop::AnswerSize);

#[test]
fn inv_5_an_answer_of_each_type_that_fills_the_bound_is_used() {
    use SpfResult::{Neutral, Pass};
    const CLIENT_6: &str = "2001:db8::1";
    let ptr = "1.2.0.192.in-addr.arpa";
    // The data, and 96 for each record and mark. First the record of `bounce.example`, then the other answer.
    let rows = [
        // Its bytes, one record, one space.
        ("v=spf1 +all", None, CLIENT, 11 + 2 * 96, Pass),
        (
            "v=spf1 a:h.example -all",
            Some(("h.example", a(CLIENT))),
            CLIENT,
            (23 + 3 * 96) + (4 + 96),
            Pass,
        ),
        (
            "v=spf1 a:h.example -all",
            Some(("h.example", Reply::Aaaa(CLIENT_6.into()))),
            CLIENT_6,
            (23 + 3 * 96) + (16 + 96),
            Pass,
        ),
        // The two hosts do not exist, and that weighs nothing. A mark counts in a TXT record only.
        (
            "v=spf1 -mx:h.example ?all",
            Some(("h.example", Reply::Mx(1, "a,%.example".into()))),
            CLIENT,
            (25 + 3 * 96) + (2 + 11 + 96),
            Neutral,
        ),
        (
            "v=spf1 -ptr ?all",
            Some((ptr, Reply::Ptr("a,%.bounce.example".into()))),
            CLIENT,
            (16 + 3 * 96) + (18 + 96),
            Neutral,
        ),
    ];
    for (record, other, client, weight, want) in rows {
        let mut dns = FakeDns::new([("bounce.example", txt(record))]);
        dns.zone
            .extend(other.map(|(name, reply)| (name.to_owned(), reply)));
        let (result, used) = mail(&dns, client, weight);
        assert_eq!((result, used.all_answers), (want, weight), "{record}");
        let (result, used) = mail(&dns, client, weight - 1);
        assert_eq!(result, TOO_LARGE, "{record}");
        assert!(used.all_answers < weight - 1, "{record}");
    }
}

#[test]
fn inv_5_records_and_marks_count_and_not_only_bytes() {
    let own = 11 + 2 * 96;
    for (texts, weight) in [
        (vec!["x"; 100], 100 * (1 + 96)),
        // Two marks each, and none in the last.
        (vec!["a b c", "a%b%c", "a,b,c"], 3 * (5 + 3 * 96)),
        (vec!["a:b;c=d\t"], 8 + 96),
        (vec![""], 96),
    ] {
        let mut dns = FakeDns::new([("bounce.example", txt("v=spf1 +all"))]);
        let texts = texts
            .iter()
            .map(|text| ("bounce.example".to_owned(), txt(text)));
        dns.zone.extend(texts);
        let (result, used) = mail(&dns, CLIENT, own + weight);
        assert_eq!((result, used.all_answers), (SpfResult::Pass, own + weight));
        assert_eq!(
            mail(&dns, CLIENT, own + weight - 1),
            (
                TOO_LARGE,
                Used {
                    queries: 1,
                    ..Used::default()
                }
            )
        );
    }
}

/// The number of the edge.
const EDGE: usize = 65_536;

/// Eleven SPF records, each of which includes the next and ends in `filling`. It is never evaluated.
fn chain(filling: &str) -> FakeDns {
    let mut dns = FakeDns::default();
    for number in 0..11 {
        let name = match number {
            0 => "bounce.example".to_owned(),
            _ => format!("i{number}.example"),
        };
        let own = match number {
            10 => "v=spf1 -all".to_owned(),
            _ => format!("v=spf1 include:i{}.example -all", number + 1),
        };
        dns.zone.push((name, txt(&(own + filling))));
    }
    dns
}

/// Over 11,000 for each record of a chain, so that the sixth is one too many. The text
/// of one is some 500 bytes at most.
fn fillings() -> [String; 2] {
    [
        " a".repeat(112),
        format!(" exists:{}.example", "%{i}".repeat(110)),
    ]
}

#[test]
fn inv_5_a_chain_of_includes_stops_at_the_bound() {
    for filling in fillings() {
        let dns = chain(&filling);
        let (result, used) = mail(&dns, CLIENT, EDGE);
        assert_eq!(result, TOO_LARGE, "{filling}");
        assert!((50_000..=EDGE).contains(&used.all_answers), "{used:?}");
        // The sixth is the one that was dropped, and SPF asks nothing after it.
        assert_eq!((used.queries, dns.asked().len()), (6, 6));
        assert!(used.answer_bytes < 1_000, "each is small");
        // Nothing else stops it.
        let (result, used) = mail(&chain(&filling), CLIENT, 1 << 20);
        assert_eq!((result, used.queries), (SpfResult::Fail, 11));
    }
}

#[test]
fn inv_5_one_record_full_of_terms_is_dropped_at_once() {
    let record = "v=spf1".to_owned() + &" a".repeat(4_093);
    assert_eq!(record.len(), 8_192);
    let dns = FakeDns::new([("bounce.example", txt(&record))]);
    let (result, used) = mail(&dns, CLIENT, EDGE);
    assert_eq!((result, used.queries), (TOO_LARGE, 1));
    assert_eq!((used.all_answers, used.answer_bytes), (0, 0));
}

/// 16 good signatures, the first of the author's domain, and 50 ARC sets, each with a key name of its own. No seal is
/// good, but the library asks for a key before it can say so.
fn many_signatures() -> String {
    let mut fields = String::new();
    for set in 1..=50 {
        let chain = if set == 1 { "none" } else { "pass" };
        let of_the_set = format!("i={set}; a=rsa-sha256; d=arc.example; s=s{set}; b=YQ==");
        write!(
            fields,
            "ARC-Seal: {of_the_set}; cv={chain}\r\n\
             ARC-Message-Signature: {of_the_set}; c=relaxed/relaxed; h=from; \
             bh=UrA8rmgY3eNBotmDWtzAmHyn5RyZv8Gea45sNGsP0zw=\r\n\
             ARC-Authentication-Results: i={set}; arc.example; none\r\n"
        )
        .unwrap();
    }
    let others = (1..16).map(|number| sign(&format!("d{number}.example"), PLAIN));
    sign("bank.example", PLAIN) + &others.collect::<String>() + &fields + PLAIN
}

/// The keys for [`many_signatures`], each of 8,000 bytes, and this policy.
fn large_keys(policy: &str) -> FakeDns {
    let mut key = format!("{ED25519_RECORD}; n=");
    key += &"x".repeat(8_000 - key.len());
    let mut dns = FakeDns::new([
        ("s._domainkey.bank.example", txt(&key)),
        ("_dmarc.bank.example", txt(policy)),
    ]);
    for number in 1..16 {
        dns.zone
            .push((format!("s._domainkey.d{number}.example"), txt(&key)));
    }
    for set in 1..=50 {
        dns.zone
            .push((format!("s{set}._domainkey.arc.example"), txt(&key)));
    }
    dns
}

/// With the bound of the edge, and a sender without an SPF record.
fn at_the_edge(dns: &FakeDns, message: &str) -> Results {
    let limits = Limits {
        all_answers: EDGE,
        query_time: Duration::from_secs(5),
        total_time: Duration::from_secs(20),
        ..WIDE
    };
    check_with(dns, message.as_bytes(), limits)
}

#[test]
fn inv_5_the_first_keys_that_fit_are_used() {
    // 8,000 and three marks: seven keys are 58,688, and 6,848 is left.
    let seven = 7 * (8_000 + 4 * 96);
    let policy = "v=DMARC1; p=reject; psd=n";
    let long = format!("{policy}; x={}", "x".repeat(7_000));
    let stopped = DmarcResult::Stopped(Stop::AnswerSize);
    for (policy, dmarc, all) in [
        (policy, DmarcResult::Pass, seven + 25 + 3 * 96),
        // It outweighs the aligned pass of the first signature.
        (long.as_str(), stopped, seven),
    ] {
        let dns = large_keys(policy);
        let results = at_the_edge(&dns, &many_signatures());
        let dkim: Vec<_> = results.dkim.iter().map(|dkim| dkim.result).collect();
        assert_eq!(dkim[..7], [DkimResult::Pass; 7]);
        assert_eq!(dkim[7..], [DkimResult::Stopped(Stop::AnswerSize); 9]);
        assert_eq!(results.arc, crate::Arc::Stopped(Stop::AnswerSize));
        assert_eq!(results.dmarc.result, dmarc);
        assert_eq!(results.used.all_answers, all);
        // What was dropped was asked for all the same.
        assert_eq!(results.used.queries, dns.asked().len());
        assert!(dns.asked().len() > 1 + 16 + 1, "{:?}", dns.asked());
        let written = header(&results);
        assert_eq!(suites::word(&written, "arc"), "fail");
        if dmarc == stopped {
            assert_eq!(suites::word(&written, "dmarc"), "permerror");
        }
    }
}

#[test]
fn inv_5_an_answer_that_fits_is_used_after_one_that_does_not() {
    let large = format!("{ED25519_RECORD}; n={}", "x".repeat(1_000));
    let mut dns = bank();
    dns.zone
        .push(("s._domainkey.large.example".into(), txt(&large)));
    let message = sign("large.example", PLAIN) + &signed();
    let run = |all_answers| {
        let limits = Limits {
            all_answers,
            ..WIDE
        };
        check_with(&dns, message.as_bytes(), limits)
    };
    let first = large.len() + 4 * 96;
    let rest = ED25519_RECORD.len() + 3 * 96 + "v=DMARC1; p=reject".len() + 2 * 96;
    let results = run(first + rest);
    assert_eq!(results.dkim[0].result, DkimResult::Pass);
    assert_eq!(results.used.all_answers, first + rest);
    // Each fits alone, and the first leaves no room for the second.
    let results = run(first);
    let stopped = DkimResult::Stopped(Stop::AnswerSize);
    let dkim = |results: &Results| [results.dkim[0].result, results.dkim[1].result];
    assert_eq!(dkim(&results), [DkimResult::Pass, stopped]);
    assert_eq!(results.used.all_answers, first);
    // The first does not fit, adds nothing, and the others are used.
    let results = run(rest);
    assert_eq!(dkim(&results), [stopped, DkimResult::Pass]);
    assert_eq!(results.dmarc.result, DmarcResult::Pass);
    assert_eq!(results.used.all_answers, rest);
    assert_eq!(results.used.answer_bytes, ED25519_RECORD.len());
}

#[test]
fn inv_5_what_spf_used_is_gone_for_the_message() {
    let stop = Stop::AnswerSize;
    let mut dns = large_keys("v=DMARC1; p=reject");
    // All but 95 bytes: no record fits any more.
    let junk = "x".repeat(EDGE - 95 - (11 + 2 * 96) - 96);
    dns.zone.push(("bounce.example".into(), txt(&junk)));
    dns.zone.push(("bounce.example".into(), txt("v=spf1 +all")));
    let checker = Checker::new(&dns, &dns).unwrap();
    let limits = Limits {
        all_answers: EDGE,
        ..WIDE
    };
    let run = |sender| {
        let first = wait(checker.check_envelope(envelope(CLIENT, "mx.example", sender), limits));
        let mut second = checker.start_message(first, NOW);
        second.write(many_signatures().as_bytes());
        wait(second.finish())
    };
    let results = run("joe@bounce.example");
    assert_eq!(results.spf.result, SpfResult::Pass);
    let dkim = results.dkim.iter().map(|dkim| dkim.result);
    assert_eq!(dkim.collect::<Vec<_>>(), [DkimResult::Stopped(stop); 16]);
    assert_eq!(results.arc, crate::Arc::Stopped(stop));
    assert_eq!(results.dmarc.result, DmarcResult::Stopped(stop));
    assert_eq!(results.used.all_answers, EDGE - 95);
    // The next message has all of it again.
    let results = run("joe@other.example");
    assert_eq!(results.dkim[0].result, DkimResult::Pass);
    assert_eq!(results.dmarc.result, DmarcResult::Pass);
}

/// Each answer comes a millisecond before the resolver gives up.
#[test]
fn inv_5_slow_answers_end_in_time() {
    let delay = 4_999;
    let most = Duration::from_secs(25);
    let limits = Limits {
        all_answers: EDGE,
        total_time: Duration::from_secs(20),
        ..WIDE
    };
    for filling in fillings() {
        let dns = FakeDns {
            delay,
            ..chain(&filling)
        };
        let checker = Checker::new(&dns, &dns).unwrap();
        let envelope = envelope(CLIENT, "mx.example", "joe@bounce.example");
        let first = wait(checker.check_envelope(envelope, limits));
        assert_eq!(first.spf().result, SpfResult::Stopped(Stop::Time));
        assert_eq!(first.used().queries, 5);
        assert!(first.used().time < most);
    }
    let dns = FakeDns {
        delay,
        ..large_keys("v=DMARC1; p=reject")
    };
    let results = at_the_edge(&dns, &many_signatures());
    let dkim: Vec<_> = results.dkim.iter().map(|dkim| dkim.result).collect();
    // The first question was for SPF.
    assert_eq!(dkim[..4], [DkimResult::Pass; 4]);
    assert_eq!(dkim[4..], [DkimResult::Stopped(Stop::Time); 12]);
    assert_eq!(results.arc, crate::Arc::Stopped(Stop::Time));
    assert_eq!(results.dmarc.result, DmarcResult::Stopped(Stop::Time));
    assert_eq!(results.used.queries, 5);
    assert!(results.used.time < most);
}

/// Every bound below what the check needs, so that each of its questions is the one stopped.
#[test]
fn inv_5_ptr_stopped_by_the_bound_never_passes() {
    let ptr = (
        "1.2.0.192.in-addr.arpa",
        Reply::Ptr("h.bounce.example".into()),
    );
    let host = ("h.bounce.example", a(CLIENT));
    // The PTR record and the address, after the record of `bounce.example`.
    let both = (16 + 96) + (4 + 96);
    for (record, more, all, want) in [
        (
            "v=spf1 -ptr +all",
            None,
            16 + 3 * 96 + both,
            SpfResult::Fail,
        ),
        (
            "v=spf1 ptr ip4:192.0.2.1 -all",
            None,
            29 + 4 * 96 + both,
            SpfResult::Pass,
        ),
        // A name that is not validated becomes `unknown`, which has an address too.
        (
            "v=spf1 exists:%{p}.p.example -all",
            Some(("h.bounce.example.p.example", a("127.0.0.2"))),
            33 + 4 * 96 + both + (4 + 96),
            SpfResult::Pass,
        ),
    ] {
        let mut dns = FakeDns::new([
            ("bounce.example", txt(record)),
            ptr.clone(),
            host.clone(),
            ("unknown.p.example", a("127.0.0.2")),
        ]);
        dns.zone
            .extend(more.map(|(name, reply)| (name.to_owned(), reply)));
        for all_answers in 0..all {
            assert_eq!(
                mail(&dns, CLIENT, all_answers).0,
                TOO_LARGE,
                "{record} {all_answers}"
            );
        }
        assert_eq!(mail(&dns, CLIENT, all).0, want, "{record}");
    }
}

#[test]
fn an_explanation_that_does_not_fit_leaves_a_fail_standing() {
    let record = "v=spf1 -all exp=why.example";
    let dns = FakeDns::new([
        ("bounce.example", txt(record)),
        ("why.example", txt(&"x".repeat(300))),
    ]);
    let (result, used) = mail(&dns, CLIENT, 27 + 3 * 96 + 300);
    assert_eq!(result, SpfResult::Fail);
    assert_eq!((used.queries, used.all_answers), (2, 27 + 3 * 96));
}

/// What the parsers of the library make for one mark, with 16 bytes for its allocation. The list of addresses can have
/// spare room, and a macro can have text before it.
#[test]
fn a_weight_covers_what_the_library_makes() {
    use mail_auth::dmarc::Uri;
    use mail_auth::spf::{Directive, Macro};
    for size in [
        size_of::<Directive>(),
        2 * size_of::<Macro>(),
        2 * size_of::<Uri>(),
    ] {
        assert!(size + 16 <= crate::dns::PIECE, "{size}");
    }
}

#[test]
fn ordinary_mail_fits_the_bound_of_the_edge() {
    let networks = |own: &str| {
        // Each is as short as such a term can be here.
        let terms = (0..).map(|n| format!(" ip4:9.9.{}.{}", n / 10, n % 10));
        let mut record = own.to_owned();
        for term in terms {
            if record.len() + term.len() > 450 {
                return record;
            }
            record += &term;
        }
        record
    };
    let includes = (0..10).fold(String::new(), |terms, n| {
        terms + &format!(" include:i{n}.example")
    });
    let mut dns = FakeDns::new([(
        "bounce.example",
        txt(&networks(&("v=spf1".to_owned() + &includes))),
    )]);
    for number in 0..10 {
        // The last one has the client.
        let own = if number == 9 {
            "v=spf1 ip4:192.0.2.1"
        } else {
            "v=spf1"
        };
        dns.zone
            .push((format!("i{number}.example"), txt(&networks(own))));
    }
    let (key, fields) = fixtures::RSA_2048;
    for selector in 1..=4 {
        dns.zone.push((
            format!("s{selector}._domainkey.bank.example"),
            txt(&format!("v=DKIM1; k=rsa; p={key}")),
        ));
    }
    for name in ["_dmarc.mail.bank.example", "_dmarc.bank.example"] {
        dns.zone.push((
            name.into(),
            txt("v=DMARC1; p=reject; rua=mailto:reports@bank.example"),
        ));
    }
    let message = fields.concat() + &PLAIN.replace("bank.example", "mail.bank.example");
    let results = at_the_edge(&dns, &message);
    assert_eq!(results.spf.result, SpfResult::Pass);
    let dkim = results.dkim.iter().map(|dkim| dkim.result);
    assert_eq!(dkim.collect::<Vec<_>>(), [DkimResult::Pass; 4]);
    assert_eq!(results.dmarc.result, DmarcResult::Pass);
    // The walk ends at `_dmarc.example`, which does not exist.
    assert_eq!(results.used.queries, 11 + 4 + 3);

    assert!((40_000..48_000).contains(&results.used.all_answers));
}

/// It weighs nothing, so nothing of it may stay (found by the review of T10c).
#[test]
fn inv_5_a_name_too_long_to_ask_for_is_not_held() {
    use crate::seam::{Dns, Expect};
    use mail_auth::{Mx, Negative, RecordSet, ResolverCache, TxtRecord};
    use std::net::{Ipv4Addr, Ipv6Addr};
    type Found<T> = Option<Result<RecordSet<T>, Negative>>;

    let fake = FakeDns::default();
    let checker = Checker::new(&fake, &fake).unwrap();
    // With its final dot the longest name has 254 bytes.
    for (length, questions) in [(254, 4), (255, 0), (100_000, 0)] {
        fake.asked.lock().unwrap().clear();
        let name = "a".repeat(length - 1) + ".";
        let mut dns = Dns::new(WIDE);
        let client = CLIENT.parse().unwrap();
        let run = checker.replay(&mut dns, Expect::Key, client, |seam| {
            let txt: Option<TxtRecord> = seam.get::<str>(&name);
            let mx: Found<Mx> = seam.get::<str>(&name);
            let ipv4: Found<Ipv4Addr> = seam.get::<str>(&name);
            let ipv6: Found<Ipv6Addr> = seam.get::<str>(&name);
            // As for any name that does not exist.
            let codes = [
                match txt {
                    Some(TxtRecord::Error(mail_auth::Error::Dns(
                        mail_auth::DnsError::RecordNotFound(code),
                    ))) => Some(code),
                    _ => None,
                },
                mx.and_then(Result::err).map(|none| none.code),
                ipv4.and_then(Result::err).map(|none| none.code),
                ipv6.and_then(Result::err).map(|none| none.code),
            ];
            Some(codes)
        });
        let codes = wait(run).unwrap_or_else(|_| panic!("stopped")).0;
        assert_eq!(codes, [Some(ResponseCode::NXDomain); 4], "{length}");
        assert_eq!(fake.asked().len(), questions, "{length}");
        assert_eq!(dns.used.queries, questions, "{length}");
        assert_eq!(dns.name_bytes(), questions * length, "{length}");
    }
}
