//! The measurements of the handoff. They check nothing the other tests do not, take long, and are run by
//! hand in a release build: `plan/status/T10.md` has the commands.

use super::*;
use crate::checker::poll_now;
use crate::seam::{Dns, Expect};
use mail_auth::arc::ArcSealer;
use mail_auth::{AuthenticatedMessage, AuthenticationResults, Parameters};
use std::fs::File;
use std::io::Read;
use std::time::Instant;

const FILE: &str = "../../target/authcheck-measure.eml";

/// A key of any size from a file, or the one of RFC 8463.
fn key() -> RsaKey<Sha256> {
    std::env::var_os("AUTHCHECK_RSA_DER").map_or_else(rsa_key, |path| {
        RsaKey::from_key_der(std::fs::read(path).unwrap().as_slice().try_into().unwrap()).unwrap()
    })
}

fn record() -> Reply {
    txt(&format!("p={}", base64_text(&key().public_key())))
}

/// Seals `message` this many times, each with a key name of its own.
fn seal(dns: &mut FakeDns, mut message: String, sets: usize) -> String {
    for set in 1..=sets {
        dns.zone
            .push((format!("s{set}._domainkey.arc.example"), record()));
        let header = {
            let dns = &*dns;
            let checker = Checker::new(dns, dns).unwrap();
            let parsed = AuthenticatedMessage::parse(message.as_bytes()).unwrap();
            let arc = ArcSealer::from_key(key()).domain("arc.example");
            let arc = arc.selector(format!("s{set}")).headers(["From", "Subject"]);
            let results = AuthenticationResults::new("arc.example");
            let client = CLIENT.parse().unwrap();
            let field = wait(
                checker.replay(&mut Dns::new(many()), Expect::Key, client, |seam| {
                    let parameters = Parameters::new(&parsed).with_cache(seam);
                    let chain = poll_now(checker.library.verify_arc(parameters))?;
                    // Nothing yet while a key is missing.
                    let set = arc.seal(&parsed, &results, &chain).ok();
                    Some(set.map(|set| set.to_header()))
                }),
            );
            field.unwrap_or_else(|_| panic!("not verified")).0.unwrap()
        };
        message.insert_str(0, &header);
    }
    message
}

fn time<T>(what: &str, run: impl FnOnce() -> T) -> T {
    let start = Instant::now();
    let result = run();
    println!("{what}: {:?}", start.elapsed());
    result
}

fn many() -> Limits {
    Limits {
        queries: 10_000,
        answer_records: 10_000,
        ..WIDE
    }
}

/// SPF with ten `mx` of ten hosts and the `%{p}` macro, 16 signatures and 50 ARC sets with a key each, and
/// a DMARC walk for each domain that passed.
#[test]
#[ignore = "a measurement, run by hand"]
fn most_queries() {
    let mut dns = FakeDns::default();
    let deep = |top: &str| format!("a.b.c.d.e.f.{top}.example");
    let author = deep("author");
    let plain = format!("From: joe@{author}\r\nSubject: x\r\n\r\nHi.\r\n");

    let sender = deep("sender");
    let terms = (0..10).fold(String::new(), |terms, n| {
        terms + &format!(" mx:%{{p}}.m{n}.example")
    });
    dns.zone
        .push((sender.clone(), txt(&format!("v=spf1{terms} -all"))));
    dns.zone.push((
        "_dmarc.sender.example".into(),
        txt("v=DMARC1; p=none; psd=n"),
    ));
    for name in 0..10 {
        let host = format!("p{name}.example");
        // Only the last name is the client's.
        dns.zone.push((
            host.clone(),
            a(if name == 9 { CLIENT } else { "198.51.100.1" }),
        ));
        dns.zone
            .push(("1.2.0.192.in-addr.arpa".into(), Reply::Ptr(host)));
    }
    for term in 0..10 {
        for host in 0..10 {
            let name = format!("h{host}.m{term}.example");
            let last = term == 9 && host == 9;
            dns.zone
                .push((name.clone(), a(if last { CLIENT } else { "198.51.100.1" })));
            dns.zone
                .push((format!("p9.example.m{term}.example"), Reply::Mx(host, name)));
        }
    }

    let mut message = plain.clone();
    for number in 0..16 {
        let domain = deep(&format!("d{number}"));
        dns.zone
            .push((format!("s._domainkey.{domain}"), txt(ED25519_RECORD)));
        dns.zone.push((
            format!("_dmarc.d{number}.example"),
            txt("v=DMARC1; p=none; psd=n"),
        ));
        message.insert_str(0, &sign(&domain, &plain));
    }
    dns.zone.push((
        "_dmarc.example".into(),
        txt("v=DMARC1; p=reject; sp=reject; np=none"),
    ));
    let message = seal(&mut dns, message, 50);
    dns.asked.lock().unwrap().clear();
    let results = time("all checks", || {
        check_from(&dns, &format!("x@{sender}"), message.as_bytes(), many())
    });
    let count = |kind: &str, part: &str| {
        let asked = dns.asked();
        asked
            .iter()
            .filter(|name| name.starts_with(kind) && name.contains(part))
            .count()
    };
    println!("queries: {}, used {:?}", dns.asked().len(), results.used);
    println!(
        "keys {}, walks {}",
        count("TXT", "_domainkey"),
        count("TXT", "_dmarc")
    );
    println!(
        "MX {}, A {}, PTR {}",
        count("MX", ""),
        count("A ", ""),
        count("PTR", "")
    );
    println!(
        "{:?} {:?} {:?}",
        results.spf.result, results.arc, results.dmarc.result
    );
    assert!(
        results
            .dkim
            .iter()
            .all(|dkim| dkim.result == DkimResult::Pass)
    );
}

/// An ARC chain asks for its keys one after the other, and each pass checks all seals before again.
#[test]
#[ignore = "a measurement, run by hand"]
fn worst_replay() {
    for sets in [1, 10, 25, 50] {
        let mut dns = FakeDns::default();
        let message = seal(&mut dns, PLAIN.to_owned(), sets);
        let results = time(&format!("{sets} ARC sets"), || {
            check_with(&dns, message.as_bytes(), many())
        });
        assert_eq!(results.arc, crate::Arc::Pass);
    }
}

/// The first run writes the message to `FILE`. The next one reads it in pieces, as the edge would.
#[test]
#[ignore = "a measurement, run by hand"]
fn large_message() {
    let mut dns = FakeDns::new([("s._domainkey.bank.example", record())]);
    for set in 1..=50 {
        dns.zone
            .push((format!("s{set}._domainkey.arc.example"), record()));
    }
    let Ok(mut file) = File::open(FILE) else {
        let body = "0123456789 abcdefghijklmnopqrstuvwxyz ABCDEFGHIJKLMNOPQRSTUVWXYZ 0123456\r\n";
        let plain = PLAIN.to_owned() + &body.repeat(50_000_000 / body.len());
        let with = DkimSigner::from_key(key())
            .domain("bank.example")
            .selector("s");
        let field = with
            .headers(["From", "Subject"])
            .sign(plain.as_bytes())
            .unwrap();
        let message = field.to_header().repeat(16) + &plain;
        std::fs::write(FILE, seal(&mut FakeDns::default(), message, 50)).unwrap();
        println!("written; run it again");
        return;
    };
    // With `AUTHCHECK_LENGTHS`, each signature covers another length, so each needs a hash of its own.
    let lengths = std::env::var_os("AUTHCHECK_LENGTHS").is_some();
    let checker = Checker::new(&dns, &dns).unwrap();
    let first = wait(checker.check_envelope(envelope(CLIENT, "x", ""), many()));
    let mut check = checker.start_message(first, NOW);
    let start = Instant::now();
    let mut piece = vec![0; 65_536];
    let mut head = String::new();
    loop {
        let read = file.read(&mut piece).unwrap();
        if read == 0 {
            break;
        }
        if lengths && !head.contains("\r\n\r\n") {
            head.push_str(std::str::from_utf8(&piece[..read]).unwrap());
            if head.contains("\r\n\r\n") {
                let changed =
                    head.split("bh=")
                        .enumerate()
                        .fold(String::new(), |head, (n, part)| {
                            let length = 49_000_000 + n;
                            if n == 0 {
                                part.to_owned()
                            } else {
                                head + &format!("l={length}; bh={part}")
                            }
                        });
                check.write(changed.as_bytes());
            }
            continue;
        }
        check.write(&piece[..read]);
    }
    println!("written to the check: {:?}", start.elapsed());
    let results = wait(check.finish());
    println!("all: {:?}", start.elapsed());
    println!(
        "{:?}",
        results
            .dkim
            .iter()
            .map(|dkim| dkim.result)
            .collect::<Vec<_>>()
    );
    println!(
        "{:?} {:?} {:?}",
        results.arc, results.dmarc.result, results.used
    );
}
