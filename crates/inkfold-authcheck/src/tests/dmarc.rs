//! Operation 2: DMARC.

use super::*;
use DmarcResult::{Fail, Pass, RefusedFrom};

fn from(domain: &str) -> String {
    format!("From: joe@{domain}\r\nSubject: x\r\n\r\nHi.\r\n")
}

/// The policy record at the top of the bank, its key, and more.
fn policy(record: &str, more: &[(&str, Reply)]) -> FakeDns {
    let mut dns = FakeDns::new([
        ("s._domainkey.bank.example", txt(ED25519_RECORD)),
        ("_dmarc.bank.example", txt(record)),
    ]);
    dns.zone.extend(
        more.iter()
            .map(|(name, reply)| ((*name).to_owned(), reply.clone())),
    );
    dns
}

/// The result, the published policy and the one in effect, for this `From` domain, unsigned.
fn verdict(dns: &FakeDns, domain: &str) -> (DmarcResult, Option<Policy>, Option<Policy>) {
    let dmarc = check(dns, from(domain).as_bytes()).dmarc;
    (dmarc.result, dmarc.published, dmarc.in_effect)
}

#[test]
fn inv_5_one_walk_asks_at_most_eight_questions() {
    for (labels, questions) in [(1, 0), (2, 2), (7, 7), (8, 8), (9, 8), (100, 8), (127, 7)] {
        let name = vec!["a"; labels].join(".");
        assert!(name.len() <= 253);
        let dns = FakeDns::default();
        assert_eq!(verdict(&dns, &name).0, DmarcResult::None);
        assert_eq!(
            dns.walk_questions(),
            questions,
            "{labels} labels, no record"
        );
        // The walk goes up to the last label with a record there too.
        let dns = FakeDns::new([("_dmarc.a", txt("v=DMARC1; p=none"))]);
        let want = if labels == 1 { DmarcResult::None } else { Fail };
        assert_eq!(verdict(&dns, &name).0, want);
        assert_eq!(
            dns.walk_questions(),
            questions,
            "{labels} labels, a record at the last"
        );
    }
}

#[test]
fn inv_5_several_walks_keep_to_eight_questions_each() {
    let deep = |top: &str| format!("a.b.c.d.e.f.g.{top}.bank.example");
    let author = from("bank.example");
    let mut dns = FakeDns::new([("_dmarc.bank.example", txt("v=DMARC1; p=reject"))]);
    let mut message = author.clone();
    // Below the author's domain, or no walk starts; with a record of their own, or they align.
    for top in ["one", "two", "three", "spf"] {
        dns.zone
            .push((format!("s._domainkey.{}", deep(top)), txt(ED25519_RECORD)));
        dns.zone.push((
            format!("_dmarc.{top}.bank.example"),
            txt("v=DMARC1; p=none; psd=n"),
        ));
        if top != "spf" {
            message.insert_str(0, &sign(&deep(top), &author));
        }
    }
    dns.zone.push((deep("spf"), txt("v=spf1 +all")));
    let sender = format!("joe@{}", deep("spf"));
    let results = check_from(&dns, &sender, message.as_bytes(), WIDE);
    assert_eq!(results.spf.result, SpfResult::Pass);
    assert_eq!(results.dkim.len(), 3);
    assert!(
        results
            .dkim
            .iter()
            .all(|dkim| dkim.result == DkimResult::Pass)
    );
    assert_eq!(results.dmarc.result, Fail);
    assert_eq!(walked_domains(&results), 5);
    let questions = dns.walk_questions();
    assert!(questions > 16 && questions <= 8 * 5, "{questions}");
}

#[test]
fn a_pass_needs_an_aligned_domain() {
    let dns = policy(
        "v=DMARC1; p=reject",
        &[("s._domainkey.evil.example", txt(ED25519_RECORD))],
    );
    let evil = check(&dns, (sign("evil.example", PLAIN) + PLAIN).as_bytes());
    assert_eq!(
        (evil.dkim[0].result, evil.dmarc.result),
        (DkimResult::Pass, Fail)
    );
    assert!(!evil.dmarc.dkim_aligned);
    let good = check(&dns, signed().as_bytes());
    assert_eq!(good.dmarc.result, Pass);
    assert!(good.dmarc.dkim_aligned && !good.dmarc.spf_aligned);
    assert_eq!(good.dmarc.domain.as_str(), "bank.example");
}

#[test]
fn an_aligned_spf_pass_is_enough() {
    let dns = policy(
        "v=DMARC1; p=reject",
        &[("bank.example", txt("v=spf1 +all"))],
    );
    let results = check_from(&dns, "x@bank.example", PLAIN.as_bytes(), WIDE);
    assert_eq!(results.dmarc.result, Pass);
    assert!(results.dmarc.spf_aligned && !results.dmarc.dkim_aligned);
    // An empty sender counts with its HELO domain.
    let checker = Checker::new(&dns, &dns).unwrap();
    let first = wait(checker.check_envelope(envelope(CLIENT, "bank.example", ""), WIDE));
    let mut second = checker.start_message(first, NOW);
    second.write(PLAIN.as_bytes());
    assert_eq!(wait(second.finish()).dmarc.result, Pass);
}

#[test]
fn the_case_of_a_domain_does_not_matter() {
    let record = "v=spf1 mx:MX.Bank.Example include:Bank2.Example a:Bank.Example -all";
    for (sender, author, want) in [
        ("x@Bank.Example", "bank.example", Pass),
        ("x@bank.example", "BANK.example", Pass),
        // SMTP allows no final dot in an address. With one nothing aligns.
        ("x@bank.example.", "bank.example", Fail),
    ] {
        let dns = policy(
            "v=DMARC1; p=reject",
            &[
                ("bank.example", txt(record)),
                ("bank2.example", txt("v=spf1 -all")),
                ("bank.example", a(CLIENT)),
            ],
        );
        let results = check_from(&dns, sender, from(author).as_bytes(), WIDE);
        assert_eq!(results.spf.result, SpfResult::Pass, "{sender}");
        assert_eq!(results.dmarc.result, want, "{sender}");
        let asked = dns.asked();
        let distinct: std::collections::HashSet<_> = asked.iter().collect();
        assert_eq!(distinct.len(), asked.len(), "{asked:?}");
        for question in &asked {
            let (_, name) = question.split_once(' ').unwrap();
            assert_eq!(name, name.to_lowercase());
        }
    }
}

#[test]
fn strict_alignment_wants_the_same_domain() {
    let message = from("mail.bank.example");
    let message = sign("bank.example", &message) + &message;
    for (mode, want) in [("", Pass), ("; adkim=r", Pass), ("; adkim=s", Fail)] {
        let dns = policy(&format!("v=DMARC1; p=reject{mode}"), &[]);
        assert_eq!(check(&dns, message.as_bytes()).dmarc.result, want, "{mode}");
    }
}

#[test]
fn a_parent_that_is_a_public_suffix_joins_nobody() {
    let author = from("bank.co.example");
    let message = sign("co.example", &author) + &author;
    for (psd, want) in [("", Pass), ("; psd=y", Fail)] {
        let dns = FakeDns::new([
            ("s._domainkey.co.example", txt(ED25519_RECORD)),
            (
                "_dmarc.co.example",
                txt(&format!("v=DMARC1; p=reject{psd}")),
            ),
        ]);
        let results = check(&dns, message.as_bytes());
        assert_eq!(
            (results.dkim[0].result, results.dmarc.result),
            (DkimResult::Pass, want)
        );
    }
}

#[test]
fn the_published_policy_and_the_one_in_effect_differ() {
    use Policy::{None, Quarantine, Reject};
    let exists = [("sub.bank.example", a("192.0.2.9"))];
    let dns = policy("v=DMARC1; p=reject; sp=quarantine; np=none", &exists);
    assert_eq!(
        verdict(&dns, "bank.example"),
        (Fail, Some(Reject), Some(Reject))
    );
    assert_eq!(
        verdict(&dns, "sub.bank.example"),
        (Fail, Some(Reject), Some(Quarantine))
    );
    assert_eq!(
        verdict(&dns, "nil.bank.example"),
        (Fail, Some(Reject), Some(None))
    );
    let dns = policy("v=DMARC1; p=reject; sp=quarantine; np=reject; t=y", &exists);
    assert_eq!(
        verdict(&dns, "bank.example"),
        (Fail, Some(Reject), Some(Quarantine))
    );
    assert_eq!(
        verdict(&dns, "sub.bank.example"),
        (Fail, Some(Reject), Some(None))
    );
    assert_eq!(
        verdict(&dns, "nil.bank.example"),
        (Fail, Some(Reject), Some(Quarantine))
    );
    let dns = policy("v=DMARC1; p=quarantine", &[]);
    assert_eq!(
        verdict(&dns, "bank.example"),
        (Fail, Some(Quarantine), Some(Quarantine))
    );
}

#[test]
fn tags_that_rfc_9989_dropped_change_nothing() {
    let dns = policy("v=DMARC1; p=reject; pct=0; rf=afrf; ri=1", &[]);
    assert_eq!(
        verdict(&dns, "bank.example"),
        (Fail, Some(Policy::Reject), Some(Policy::Reject))
    );
}

#[test]
fn a_record_with_a_bad_policy_counts_only_with_a_report_address() {
    let dns = policy("v=DMARC1; p=junk; rua=mailto:x@bank.example", &[]);
    assert_eq!(
        verdict(&dns, "bank.example"),
        (Fail, Some(Policy::None), Some(Policy::None))
    );
    let dns = policy("v=DMARC1; p=junk", &[]);
    for domain in ["bank.example", "sub.bank.example"] {
        assert_eq!(verdict(&dns, domain), (DmarcResult::PermError, None, None));
    }
    let written = header(&check(&dns, signed().as_bytes()));
    assert_eq!(suites::word(&written, "dmarc"), "permerror");
}

#[test]
fn two_records_at_one_name_are_discarded_and_the_walk_goes_on() {
    let twice = |name: &'static str| {
        [
            (name, txt("v=DMARC1; p=none")),
            (name, txt("v=DMARC1; p=none")),
        ]
    };
    let dns = policy("v=DMARC1; p=reject", &twice("_dmarc.sub.bank.example"));
    let (result, published, _) = verdict(&dns, "sub.bank.example");
    assert_eq!((result, published), (Fail, Some(Policy::Reject)));
    let dns = FakeDns::new(twice("_dmarc.bank.example"));
    assert_eq!(verdict(&dns, "bank.example").0, DmarcResult::None);
}

#[test]
fn only_one_from_field_with_one_address_can_pass() {
    let body = "Subject: hello\r\n\r\nHi.\r\n";
    let one = "From: joe@bank.example\r\n";
    let run = |fields: &str| {
        let plain = fields.to_owned() + body;
        check(&bank(), (sign("bank.example", &plain) + &plain).as_bytes())
    };
    assert_eq!(run(one).dmarc.result, Pass);
    // The four that the library passes. The signature is good, so only the `From` rule stops them.
    for fields in [
        format!("{one}From: jim@bank.example\r\n"),
        "From: joe@bank.example, jim@bank.example\r\n".to_owned(),
        format!("{one}From:\r\n"),
        format!("{one}From: nobody\r\n"),
    ] {
        let results = run(&fields);
        assert_eq!(results.dkim[0].result, DkimResult::Pass, "{fields:?}");
        assert_eq!(results.dmarc.result, RefusedFrom, "{fields:?}");
        assert_eq!(suites::word(&header(&results), "dmarc"), "permerror");
    }
    for fields in [
        format!("From:\r\n{one}"),
        format!("{one}FROM : jim@bank.example\r\n"),
        "From:\r\n".to_owned(),
        "From: nobody\r\n".to_owned(),
        "From: joe@\r\n".to_owned(),
        String::new(),
    ] {
        let message = sign("bank.example", PLAIN) + &fields + body;
        let results = check(&bank(), message.as_bytes());
        assert_eq!(results.dmarc.result, RefusedFrom, "{fields:?}");
        assert_eq!(suites::word(&header(&results), "dmarc"), "permerror");
    }
}
