//! The measurements of the handoff. They check nothing the other tests do not, take long, and are run by
//! hand in a release build: `plan/status/T10.md` has the commands.

use super::*;
use crate::checker::poll_now;
use crate::seam::{Dns, Expect};
use mail_auth::arc::ArcSealer;
use mail_auth::crypto::SigningKey;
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
fn seal(dns: &mut FakeDns, message: String, sets: usize) -> String {
    seal_with(dns, message, sets, key, "arc.example", &record())
}

fn seal_with<K: SigningKey<Hasher = Sha256>>(
    dns: &mut FakeDns,
    mut message: String,
    sets: usize,
    key: impl Fn() -> K,
    domain: &str,
    record: &Reply,
) -> String {
    for set in 1..=sets {
        dns.zone
            .push((format!("s{set}._domainkey.{domain}"), record.clone()));
        let header = {
            let dns = &*dns;
            let checker = Checker::new(dns, dns).unwrap();
            let parsed = AuthenticatedMessage::parse(message.as_bytes()).unwrap();
            let arc = ArcSealer::from_key(key()).domain(domain);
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

/// SPF with ten `mx` of ten hosts, 16 signatures and 50 ARC sets with a key each, and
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
        terms + &format!(" mx:m{n}.example")
    });
    dns.zone
        .push((sender.clone(), txt(&format!("v=spf1{terms} -all"))));
    dns.zone.push((
        "_dmarc.sender.example".into(),
        txt("v=DMARC1; p=none; psd=n"),
    ));
    for term in 0..10 {
        for host in 0..10 {
            let name = format!("h{host}.m{term}.example");
            let last = term == 9 && host == 9;
            dns.zone
                .push((name.clone(), a(if last { CLIENT } else { "198.51.100.1" })));
            dns.zone
                .push((format!("m{term}.example"), Reply::Mx(host, name)));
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
    let checker = Checker::new(&dns, &dns).unwrap();
    let first = wait(checker.check_envelope(envelope(CLIENT, "x", ""), many()));
    let mut check = checker.start_message(first, NOW);
    let start = Instant::now();
    let mut piece = vec![0; 65_536];
    loop {
        let read = file.read(&mut piece).unwrap();
        if read == 0 {
            break;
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

/// For the measurement `filled` of `edge-smtpd`: a message, and a zone with a line for each record. The first line of the
/// zone is the question to hold at, and the domain of the sender.
fn write_out(name: &str, message: &str, dns: &FakeDns, hold: &str, sender: &str) {
    let mut zone = vec![format!("{hold}\t{sender}")];
    zone.extend(dns.zone.iter().map(|(name, reply)| match reply {
        Reply::Txt(text) => format!("{name}\tTXT\t{}", str::from_utf8(text).unwrap()),
        Reply::Mx(preference, host) => format!("{name}\tMX\t{preference}\t{host}"),
        Reply::A(address) => format!("{name}\tA\t{address}"),
        _ => panic!("not written"),
    }));
    std::fs::write(format!("../../target/{name}.eml"), message).unwrap();
    std::fs::write(format!("../../target/{name}.zone"), zone.join("\n")).unwrap();
}

/// As many good ARC sets as 65,536 bytes of header hold, up to 50, each with the key of `AUTHCHECK_RSA_DER` under a name
/// of its own. The library reads them all before it is done, and that of the first set last.
#[test]
#[ignore = "a measurement, run by hand"]
fn write_arc_keys() {
    let one = seal(&mut FakeDns::default(), PLAIN.to_owned(), 1).len() - PLAIN.len();
    // Two digits more for each number of a set, and the longer word for the chain.
    let sets = (65_000 / (one + 10)).min(50);
    let mut dns = FakeDns::default();
    let message = seal(&mut dns, PLAIN.to_owned(), sets);
    assert_eq!(
        check_with(&dns, message.as_bytes(), many()).arc,
        crate::Arc::Pass
    );
    println!("{sets} sets, {} bytes", message.len());
    let hold = "s1._domainkey.arc.example.";
    write_out("authcheck-arc-keys", &message, &dns, hold, "i0.example");
}

/// The 305 questions of `most_queries`, each at a name as long as it can be there, within the bound of the edge. What the
/// checks leave of the bound goes to records of one byte.
#[test]
#[ignore = "a measurement, run by hand"]
fn write_longest_names() {
    let (l, m) = ("l".repeat(63), "m".repeat(49));
    // Eight labels, 238 bytes: `s50._domainkey.` comes in front of it.
    let deep = |top: &str| {
        let top = format!("{top:t<63}");
        let start = format!("a.b.c.{}.{l}.{l}.{top}.example", "d".repeat(32));
        assert_eq!(start.len(), 238);
        start
    };
    let limits = Limits {
        queries: 305,
        signatures: 116,
        answer_bytes: 8_192,
        answer_records: 100,
        all_answers: 65_536,
        header_bytes: 65_536,
        from_bytes: 4_096,
        ..WIDE
    };
    let none = "v=DMARC1;p=none;psd=n";
    let mut dns = FakeDns::default();
    let top = |name: &str| format!("_dmarc.{name:t<63}.example");

    let sender = deep("sender");
    let mut spf = vec!["v=spf1".to_owned()];
    for term in 0..10 {
        let name = format!("{l}.{l}.{l}.{m}.m{term}.example");
        assert_eq!(name.len(), 252);
        spf.push(format!("mx:{name}"));
        for host in 0..10 {
            let host_name = format!("{l}.{l}.{l}.{m}.{term}{host}.example");
            // One address is enough for the others not to count as lookups that find nothing.
            if host == 9 {
                let address = if term == 9 { CLIENT } else { "198.51.100.1" };
                dns.zone.push((host_name.clone(), a(address)));
            }
            dns.zone.push((name.clone(), Reply::Mx(host, host_name)));
        }
    }
    dns.zone.push((sender.clone(), txt(&spf.join(" "))));
    dns.zone.push((top("sender"), txt(none)));

    let author = deep("author");
    let plain = format!("From: a@{author}\r\n\r\nHi.\r\n");
    let key = "k=ed25519;p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";
    let mut message = plain.clone();
    for number in 0..16 {
        let domain = deep(&format!("d{number}x"));
        dns.zone.push((format!("s._domainkey.{domain}"), txt(key)));
        dns.zone.push((top(&format!("d{number}x")), txt(none)));
        message.insert_str(0, &sign(&domain, &plain));
    }
    dns.zone.push((
        "_dmarc.example".into(),
        txt("v=DMARC1;p=reject;sp=reject;np=none"),
    ));
    let arc = deep("arc");
    let message = seal_with(&mut dns, message, 50, ed25519_key, &arc, &txt(key));

    let run = |dns: &FakeDns| {
        dns.asked.lock().unwrap().clear();
        check_from(dns, &format!("x@{sender}"), message.as_bytes(), limits)
    };
    // The resolver of the product adds a dot to each of the hosts.
    let mut left = 65_536 - 100 - run(&dns).used.all_answers;
    for name in [sender.clone(), "_dmarc.example".into()] {
        let records = (left / 97).min(99);
        dns.zone.extend(vec![(name, txt("x")); records]);
        left -= records * 97;
    }
    let results = run(&dns);
    println!("{:?}, {} bytes left", results.used, left);
    assert_eq!(results.used.queries, 305);
    assert_eq!(results.spf.result, SpfResult::Pass);
    assert_eq!(results.arc, crate::Arc::Pass);
    let asked = dns.asked();
    println!(
        "names: {} bytes",
        asked.iter().map(String::len).sum::<usize>()
    );
    let texts = asked
        .iter()
        .rev()
        .find_map(|question| question.strip_prefix("TXT "));
    write_out("authcheck-names", &message, &dns, texts.unwrap(), &sender);
}
