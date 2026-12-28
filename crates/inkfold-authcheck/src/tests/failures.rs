//! The two tables of DNS failures: a test for each column, with every row in it.

use super::*;

const NO_ANSWER: Stop = Stop::NoAnswer;
const PTR: &str = "1.2.0.192.in-addr.arpa";

/// The rows. "Junk" is a TXT record that is no record of the kind looked for.
fn rows() -> [(&'static str, Option<Reply>); 6] {
    [
        ("SERVFAIL", Some(SERVFAIL)),
        ("REFUSED", Some(REFUSED)),
        ("no answer", Some(Reply::Silent)),
        ("no such name", None),
        ("no data", Some(Reply::Empty)),
        ("junk", Some(txt("junk"))),
    ]
}

fn with(mut dns: FakeDns, name: &str, reply: Option<Reply>) -> FakeDns {
    dns.zone.extend(reply.map(|reply| (name.to_owned(), reply)));
    dns
}

/// SPF with this record, when `name` gets each row in turn. The wants are for: temporary, no answer, no
/// such name, no data, junk.
fn spf_column(record: &str, zone: &[(&str, Reply)], name: &str, want: [SpfResult; 5]) {
    for (row, (label, reply)) in rows().into_iter().enumerate() {
        let mut dns = FakeDns::new([("bounce.example", txt(record))]);
        dns.zone.extend(
            zone.iter()
                .map(|(name, reply)| ((*name).to_owned(), reply.clone())),
        );
        let dns = with(dns, name, reply);
        let got = spf(&dns, CLIENT, "mx.example", "joe@bounce.example", WIDE).result;
        assert_eq!(got, want[row.saturating_sub(1)], "{record}, {label}");
    }
}

#[test]
fn spf_own_record() {
    for (row, (label, reply)) in rows().into_iter().enumerate() {
        let dns = with(FakeDns::default(), "bounce.example", reply);
        let got = spf(&dns, CLIENT, "mx.example", "joe@bounce.example", WIDE).result;
        let want = match row {
            0 | 1 => SpfResult::TempError,
            2 => SpfResult::Stopped(NO_ANSWER),
            _ => SpfResult::None,
        };
        assert_eq!(got, want, "{label}");
    }
}

#[test]
fn spf_a_mx_and_exists() {
    use SpfResult::{Fail, Stopped, TempError};
    let want = [TempError, Stopped(NO_ANSWER), Fail, Fail, Fail];
    for term in ["a", "mx", "exists"] {
        spf_column(
            &format!("v=spf1 {term}:h.x.example -all"),
            &[],
            "h.x.example",
            want,
        );
    }
    // The address of a mail host.
    let zone = [("x.example", Reply::Mx(1, "h.x.example".into()))];
    spf_column("v=spf1 mx:x.example -all", &zone, "h.x.example", want);
}

#[test]
fn spf_include_and_redirect() {
    use SpfResult::{PermError, Stopped, TempError};
    let want = [
        TempError,
        Stopped(NO_ANSWER),
        PermError,
        PermError,
        PermError,
    ];
    spf_column("v=spf1 include:h.x.example +all", &[], "h.x.example", want);
    spf_column("v=spf1 redirect=h.x.example", &[], "h.x.example", want);
}

#[test]
fn spf_ptr() {
    use SpfResult::{Pass, Stopped};
    // "No match" makes `-ptr +all` pass, and only a missing answer must not.
    let want = [Pass, Stopped(NO_ANSWER), Pass, Pass, Pass];
    spf_column("v=spf1 -ptr +all", &[], PTR, want);
    // `h.bounce.example` would match, if its address could be had.
    let zone = [(PTR, Reply::Ptr("h.bounce.example".into()))];
    spf_column("v=spf1 -ptr +all", &zone, "h.bounce.example", want);
}

#[test]
fn spf_ptr_skips_a_name_and_takes_the_next() {
    for (reply, want) in [
        (SERVFAIL, SpfResult::Pass),
        (REFUSED, SpfResult::Pass),
        (Reply::Silent, SpfResult::Stopped(NO_ANSWER)),
    ] {
        let dns = FakeDns::new([
            ("bounce.example", txt("v=spf1 ptr -all")),
            (PTR, Reply::Ptr("bad.bounce.example".into())),
            (PTR, Reply::Ptr("good.bounce.example".into())),
            ("bad.bounce.example", reply),
            ("good.bounce.example", a(CLIENT)),
        ]);
        let got = spf(&dns, CLIENT, "mx.example", "joe@bounce.example", WIDE).result;
        assert_eq!(got, want);
    }
}

#[test]
fn spf_p_macro() {
    use SpfResult::{Pass, Stopped};
    let record = "v=spf1 exists:%{p}.p.example -all";
    let want = [Pass, Stopped(NO_ANSWER), Pass, Pass, Pass];
    let unknown = ("unknown.p.example", a("127.0.0.2"));
    spf_column(record, std::slice::from_ref(&unknown), PTR, want);
    let zone = [unknown, (PTR, Reply::Ptr("h.bounce.example".into()))];
    spf_column(record, &zone, "h.bounce.example", want);
    // No question is built from a macro that is not known yet.
    let dns = FakeDns::new([
        ("bounce.example", txt(record)),
        (PTR, Reply::Ptr("h.bounce.example".into())),
        ("h.bounce.example", a(CLIENT)),
        ("h.bounce.example.p.example", a("127.0.0.2")),
    ]);
    let got = spf(&dns, CLIENT, "mx.example", "joe@bounce.example", WIDE).result;
    assert_eq!((got, dns.asked().len()), (Pass, 4));
    // A name that is skipped leaves the next one.
    for (reply, want) in [(SERVFAIL, Pass), (Reply::Silent, Stopped(NO_ANSWER))] {
        let dns = FakeDns::new([
            ("bounce.example", txt(record)),
            (PTR, Reply::Ptr("bad.bounce.example".into())),
            (PTR, Reply::Ptr("good.bounce.example".into())),
            ("bad.bounce.example", reply),
            ("good.bounce.example", a(CLIENT)),
            ("good.bounce.example.p.example", a("127.0.0.2")),
        ]);
        let got = spf(&dns, CLIENT, "mx.example", "joe@bounce.example", WIDE).result;
        assert_eq!(got, want);
    }
}

#[test]
fn dkim_key() {
    for (row, (label, reply)) in rows().into_iter().enumerate() {
        let dns = with(FakeDns::default(), "s._domainkey.bank.example", reply);
        let want = match row {
            0 | 1 => DkimResult::TempError,
            2 => DkimResult::Stopped(NO_ANSWER),
            _ => DkimResult::PermError,
        };
        assert_eq!(
            check(&dns, signed().as_bytes()).dkim[0].result,
            want,
            "{label}"
        );
    }
}

#[test]
fn arc_key() {
    let (_, message) = suites::arc_chain();
    for (row, (label, reply)) in rows().into_iter().enumerate() {
        let dns = with(FakeDns::default(), "dummy._domainkey.example.org", reply);
        let results = check(&dns, message.as_bytes());
        let want = if row == 2 {
            crate::Arc::Stopped(NO_ANSWER)
        } else {
            crate::Arc::Fail
        };
        assert_eq!(results.arc, want, "{label}");
        assert_eq!(suites::word(&header(&results), "arc"), "fail");
    }
}

/// A message from `mail.bank.example`, signed by its parent domain.
fn from_below() -> String {
    let message = PLAIN.replace("bank.example", "mail.bank.example");
    sign("bank.example", &message) + &message
}

/// The signature passes, and its domain aligns: that changes no cell.
#[test]
fn dmarc_walk() {
    for (row, (label, reply)) in rows().into_iter().enumerate() {
        let dns = FakeDns::new([("s._domainkey.bank.example", txt(ED25519_RECORD))]);
        let mut dns = with(dns, "_dmarc.mail.bank.example", reply);
        // Without a record further up.
        let without = check(&dns, from_below().as_bytes()).dmarc;
        dns.zone
            .push(("_dmarc.bank.example".into(), txt("v=DMARC1; p=reject")));
        dns.asked.lock().unwrap().clear();
        let results = check(&dns, from_below().as_bytes());
        assert_eq!(results.dkim[0].result, DkimResult::Pass);
        let (nothing, found) = match row {
            0 | 1 => (DmarcResult::TempError, DmarcResult::TempError),
            2 => (
                DmarcResult::Stopped(NO_ANSWER),
                DmarcResult::Stopped(NO_ANSWER),
            ),
            _ => (DmarcResult::None, DmarcResult::Pass),
        };
        assert_eq!(
            (without.result, results.dmarc.result),
            (nothing, found),
            "{label}"
        );
        let goes_on = dns.asked().contains(&"TXT _dmarc.bank.example.".to_owned());
        assert_eq!(goes_on, row > 2, "{label}");
    }
}

/// The walk from a domain that passed, which only decides whether it aligns.
#[test]
fn dmarc_walk_for_alignment() {
    let message = sign("a.bank.example", PLAIN) + PLAIN;
    for (reply, want) in [
        (SERVFAIL, DmarcResult::TempError),
        (REFUSED, DmarcResult::TempError),
        (Reply::Silent, DmarcResult::Stopped(NO_ANSWER)),
        (Reply::Empty, DmarcResult::Pass),
    ] {
        let dns = FakeDns::new([
            ("s._domainkey.a.bank.example", txt(ED25519_RECORD)),
            ("a.bank.example", txt("v=spf1 +all")),
            ("_dmarc.bank.example", txt("v=DMARC1; p=reject")),
            ("_dmarc.a.bank.example", reply),
        ]);
        assert_eq!(check(&dns, message.as_bytes()).dmarc.result, want);
        let results = check_from(&dns, "x@a.bank.example", PLAIN.as_bytes(), WIDE);
        assert_eq!(
            (results.spf.result, results.dmarc.result),
            (SpfResult::Pass, want)
        );
    }
}

#[test]
fn dmarc_existence_lookup_of_np() {
    use DmarcResult::{Pass, Stopped, TempError};
    for (label, reply, result, policy) in [
        ("SERVFAIL", Some(SERVFAIL), TempError, None),
        ("REFUSED", Some(REFUSED), TempError, None),
        ("no answer", Some(Reply::Silent), Stopped(NO_ANSWER), None),
        ("no such name", None, Pass, Some(Policy::Reject)),
        (
            "no data",
            Some(Reply::Empty),
            Pass,
            Some(Policy::Quarantine),
        ),
        (
            "records",
            Some(a("192.0.2.7")),
            Pass,
            Some(Policy::Quarantine),
        ),
    ] {
        let dns = FakeDns::new([
            ("s._domainkey.bank.example", txt(ED25519_RECORD)),
            (
                "_dmarc.bank.example",
                txt("v=DMARC1; p=none; sp=quarantine; np=reject"),
            ),
        ]);
        let dns = with(dns, "mail.bank.example", reply);
        let dmarc = check(&dns, from_below().as_bytes()).dmarc;
        assert_eq!((dmarc.result, dmarc.in_effect), (result, policy), "{label}");
        assert_eq!(dmarc.published, Some(Policy::None), "{label}");
    }
}

/// `hickory` answers these names itself when it has no server, so the library would take a failure there
/// for "no such address", or for an address of its own.
#[test]
fn a_failure_at_a_name_the_library_answers_itself_never_passes() {
    for host in [
        "localhost",
        "a.localhost",
        "x.invalid",
        "x.onion",
        "x.home.arpa",
    ] {
        for reply in [SERVFAIL, REFUSED, Reply::Silent] {
            for term in ["a", "mx", "exists"] {
                let record = format!("v=spf1 -{term}:{host} +all");
                let dns = FakeDns::new([("bounce.example", txt(&record)), (host, reply.clone())]);
                let got = spf(&dns, CLIENT, "mx.example", "joe@bounce.example", WIDE).result;
                assert_eq!(got, SpfResult::Stopped(NO_ANSWER), "{record}");
            }
        }
    }
    for client in ["127.0.0.1", "::1"] {
        let mut dns = FakeDns::new([("bounce.example", txt("v=spf1 -ptr +all"))]);
        let name = reverse(client.parse().unwrap());
        dns.zone
            .push((name.trim_end_matches('.').to_owned(), SERVFAIL));
        let got = spf(&dns, client, "mx.example", "joe@bounce.example", WIDE).result;
        assert_eq!(got, SpfResult::Stopped(NO_ANSWER), "{client}");
    }
}
