//! Operation 1: the rules this crate adds, and the library's limits.

use super::*;

const SENDER: &str = "joe@bounce.example";

/// The result for a sender whose domain has this record.
fn record(record: &str) -> SpfResult {
    let dns = FakeDns::new([("bounce.example", txt(record))]);
    spf(&dns, CLIENT, "mx.example", SENDER, WIDE).result
}

#[test]
fn prefix_lengths_follow_the_grammar() {
    let valid = [
        "ip4:10.0.0.1",
        "ip4:10.0.0.0/0",
        "ip4:10.0.0.0/8",
        "ip4:10.0.0.1/32",
        "ip6:2001:db8::1",
        "ip6:2001:db8::/0",
        "ip6:2001:db8::1/128",
        "a",
        "a/24",
        "a//64",
        "a/24//64",
        "a:h.example",
        "a:h.example/0",
        "a:h.example/32//128",
        "a:h/x.example",
        "a:h/1.example/24",
        // The digits at the end of a name are the name's.
        "a:h.example2/24",
        "mx",
        "mx/24//64",
        "MX:h.example//0",
        "-A/24",
        "+a/24",
        "?a/24",
        "~a/24",
        "x=h.example",
    ];
    for term in valid {
        assert_ne!(
            record(&format!("v=spf1 {term} ?all")),
            SpfResult::PermError,
            "{term}"
        );
    }
    let invalid = [
        "ip4",
        "ip4:",
        "ip4:/8",
        "ip4:10.0.0.1/",
        "ip4:10.0.0.1/33",
        "ip4:10.0.0.1/08",
        "ip4:10.0.0.1/8//64",
        "ip4/8",
        "ip6:2001:db8::1/129",
        "ip6:2001:db8::1/00",
        "a/",
        "a/33",
        "a/01",
        "a//129",
        "a//",
        "a/24//",
        "a/24/64",
        "a/24//64/",
        "a//64/24",
        "a:",
        "a:/24",
        "a:h.example/33",
        "a:h.example/1/24",
        "a:h.example/24//64//64",
        "a:h.example///64",
        "a:h.example2/99",
        "mx/99",
        "-mx/99",
        "A/99",
        "?a/99",
        "~a/99",
        "+a/99",
    ];
    for term in invalid {
        // The bad term comes after one that matches, so only a check of the whole record finds it.
        let result = record(&format!("v=spf1 ip4:{CLIENT} {term}"));
        assert_eq!(result, SpfResult::PermError, "{term}");
    }
}

#[test]
fn every_byte_of_a_record_is_printable() {
    assert_eq!(record("v=spf1 +all x=~"), SpfResult::Pass);
    for byte in ['\0', '\t', '\r', '\n', '\u{1f}', '\u{7f}', '\u{e9}'] {
        assert_eq!(
            record(&format!("v=spf1 +all x={byte}")),
            SpfResult::PermError
        );
    }
}

#[test]
fn only_an_exact_version_section_makes_a_record() {
    for other in [
        "v=spf10 +all",
        "v=spf1\t+all",
        " v=spf1 +all",
        "v=spf",
        "",
        "spf2.0/pra +all",
    ] {
        assert_eq!(record(other), SpfResult::None, "{other:?}");
    }
    assert_eq!(record("v=spf1"), SpfResult::Neutral);
    assert_eq!(record("V=SpF1 +all"), SpfResult::Pass);
}

#[test]
fn two_records_are_a_permanent_error_wherever_they_stand() {
    for via in ["v=spf1 include:h.example ?all", "v=spf1 redirect=h.example"] {
        let with = |records: &[&str]| {
            let mut dns = FakeDns::new([
                ("bounce.example", txt(via)),
                ("bounce.example", txt("google-site-verification=x")),
            ]);
            dns.zone.extend(
                records
                    .iter()
                    .map(|record| ("h.example".to_owned(), txt(record))),
            );
            spf(&dns, CLIENT, "mx.example", SENDER, WIDE).result
        };
        assert_eq!(with(&["v=spf1 +all"]), SpfResult::Pass);
        assert_eq!(with(&["v=spf1 +all", "V=SPF1 +all"]), SpfResult::PermError);
        assert_eq!(with(&["v=spf1 +all ip4:1.2.3.4/33"]), SpfResult::PermError);
    }
}

#[test]
fn an_empty_sender_is_checked_by_its_helo_name() {
    let dns = FakeDns::new([("mx.example", txt("v=spf1 +all"))]);
    let found = spf(&dns, CLIENT, "mx.example", "", WIDE);
    assert_eq!(
        (found.result, found.domain.as_str()),
        (SpfResult::Pass, "mx.example")
    );
    // In no other case does the name count.
    let found = spf(&dns, CLIENT, "mx.example", SENDER, WIDE);
    assert_eq!(
        (found.result, found.domain.as_str()),
        (SpfResult::None, "bounce.example")
    );
}

#[test]
fn the_longest_legal_name_is_asked_for_and_no_longer_one() {
    let label = "a".repeat(49);
    for (extra, want, questions) in [(3, SpfResult::Pass, 1), (4, SpfResult::None, 0)] {
        let domain = format!("{}{}", format!("{label}.").repeat(5), "b".repeat(extra));
        assert_eq!(domain.len(), 250 + extra);
        let dns = FakeDns::new([(&domain, txt("v=spf1 +all"))]);
        let found = spf(&dns, CLIENT, "mx.example", &format!("x@{domain}"), WIDE);
        assert_eq!((found.result, dns.asked().len()), (want, questions));
    }
}

#[test]
fn a_wrapped_ipv4_client_is_an_ipv4_client() {
    let dns = FakeDns::new([("bounce.example", txt("v=spf1 ip4:192.0.2.1 -all"))]);
    let client = "::ffff:192.0.2.1";
    assert_eq!(
        spf(&dns, client, "mx.example", SENDER, WIDE).result,
        SpfResult::Pass
    );
}

#[test]
fn exists_asks_for_an_ipv4_address_only() {
    let dns = FakeDns::new([
        ("bounce.example", txt("v=spf1 exists:h.x.test -all")),
        ("h.x.test", Reply::Aaaa("2001:db8::1".into())),
    ]);
    assert_eq!(
        spf(&dns, "2001:db8::9", "mx.example", SENDER, WIDE).result,
        SpfResult::Fail
    );
}

/// `count` hosts whose address is not the client's, and a record for each.
fn hosts(count: usize, record: impl Fn(String) -> (String, Reply)) -> FakeDns {
    let mut dns = FakeDns::default();
    for number in 0..count {
        dns.zone.push(record(format!("h{number}.example")));
        dns.zone
            .push((format!("h{number}.example"), a("198.51.100.1")));
    }
    dns
}

#[test]
fn inv_5_an_eleventh_lookup_is_a_permanent_error() {
    for (count, want) in [(10, SpfResult::Fail), (11, SpfResult::PermError)] {
        let mut dns = hosts(count, |host| (host, Reply::Empty));
        let terms: String = (0..count).fold(String::new(), |terms, n| {
            terms + &format!(" a:h{n}.example")
        });
        dns.zone
            .push(("bounce.example".into(), txt(&format!("v=spf1{terms} -all"))));
        assert_eq!(spf(&dns, CLIENT, "mx.example", SENDER, WIDE).result, want);
    }
}

#[test]
fn inv_5_an_eleventh_host_of_one_mx_is_a_permanent_error() {
    for (count, want) in [(10, SpfResult::Fail), (11, SpfResult::PermError)] {
        let mut dns = hosts(count, |host| ("bounce.example".into(), Reply::Mx(1, host)));
        dns.zone
            .push(("bounce.example".into(), txt("v=spf1 mx -all")));
        assert_eq!(spf(&dns, CLIENT, "mx.example", SENDER, WIDE).result, want);
    }
}

#[test]
fn inv_5_a_third_lookup_that_finds_nothing_is_a_permanent_error() {
    assert_eq!(record("v=spf1 a:x1.test a:x2.test -all"), SpfResult::Fail);
    assert_eq!(
        record("v=spf1 a:x1.test a:x2.test a:x3.test -all"),
        SpfResult::PermError
    );
}

#[test]
fn inv_5_records_that_include_each_other_end() {
    let dns = FakeDns::new([("bounce.example", txt("v=spf1 include:bounce.example +all"))]);
    assert_eq!(
        spf(&dns, CLIENT, "mx.example", SENDER, WIDE).result,
        SpfResult::PermError
    );
    assert_eq!(dns.asked().len(), 1);
    let dns = FakeDns::new([
        ("bounce.example", txt("v=spf1 include:other.example +all")),
        ("other.example", txt("v=spf1 include:bounce.example +all")),
    ]);
    assert_eq!(
        spf(&dns, CLIENT, "mx.example", SENDER, WIDE).result,
        SpfResult::PermError
    );
    assert_eq!(dns.asked().len(), 2);
}

#[test]
fn a_missing_explanation_leaves_a_fail_standing() {
    for reply in [Reply::Silent, SERVFAIL] {
        let dns = FakeDns::new([
            ("bounce.example", txt("v=spf1 -all exp=why.example")),
            ("why.example", reply),
        ]);
        assert_eq!(
            spf(&dns, CLIENT, "mx.example", SENDER, WIDE).result,
            SpfResult::Fail
        );
        assert!(dns.asked().contains(&"TXT why.example.".to_owned()));
    }
    // An address without an answer is no explanation: the client might have been that host.
    let dns = FakeDns::new([
        ("bounce.example", txt("v=spf1 ptr -all")),
        ("1.2.0.192.in-addr.arpa", Reply::Silent),
    ]);
    let result = spf(&dns, CLIENT, "mx.example", SENDER, WIDE).result;
    assert_eq!(result, SpfResult::Stopped(Stop::NoAnswer));
}

#[test]
fn each_result_of_the_rfc_has_its_word() {
    let words = [
        ("v=spf1 +all", "pass"),
        ("v=spf1 -all", "fail"),
        ("v=spf1 ~all", "softfail"),
        ("v=spf1 ?all", "neutral"),
        ("v=spf1 a/33", "permerror"),
        ("nothing", "none"),
    ];
    for (record, word) in words {
        let dns = FakeDns::new([("bounce.example", txt(record))]);
        let written = header(&check(&dns, PLAIN.as_bytes()));
        assert_eq!(suites::word(&written, "spf"), word);
    }
}
