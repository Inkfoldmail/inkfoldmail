//! Tests of the three steps. No test opens a socket: DNS is the table in `FakeDns`.

mod arguments;
mod fake;
mod missing;
mod pairs;
mod records;
mod vault_files;
mod verdicts;
mod web;
mod zones;

use crate::facts::*;
use crate::options::*;
use crate::report::*;
use fake::{FakeDns, Reply, wait};
use std::net::IpAddr;

/// The report for the passing fixtures, written out by hand.
const PASSING: &str = "\
PASS  MX home.example: mail for this domain goes to the edge
PASS  reverse DNS, IPv4: each address has a name that leads back to it
PASS  reverse DNS, IPv6: each address has a name that leads back to it
PASS  SPF: the edge may send mail for this domain
NOT CHECKED YET  DKIM: this version cannot make this check
PASS  DMARC: a policy record was found
NOT CHECKED YET  MTA-STS: this version cannot make this check
NOT CHECKED YET  TLS-RPT: this version cannot make this check
NOT CHECKED YET  TLSA: this version cannot make this check
NOT CHECKED YET  port 25 in: this version cannot make this check
NOT CHECKED YET  port 25 out: this version cannot make this check
PASS  Spamhaus ZEN: the edge is not listed
PASS  Barracuda: the edge is not listed
PASS  SpamCop: the edge is not listed
NOT CHECKED YET  WireGuard: this version cannot make this check
NOT CHECKED YET  EVP: this version cannot make this check
NOT CHECKED YET  clock: this version cannot make this check
NOT CHECKED YET  certificates: this version cannot make this check
NOT CHECKED YET  test mail: this version cannot make this check
";

// The numbers of the lines, as in the table of the card.
const MX: usize = 1;
const REVERSE_4: usize = 2;
const REVERSE_6: usize = 3;
const SPF: usize = 4;
const DMARC: usize = 6;
const ZEN: usize = 12;
const BARRACUDA: usize = 13;
const SPAMCOP: usize = 14;
const WITH_FACTS: [usize; 8] = [
    MX, REVERSE_4, REVERSE_6, SPF, DMARC, ZEN, BARRACUDA, SPAMCOP,
];

const MX_FAILS: &str = "FAIL  MX home.example: mail for this domain does not go only to the edge; point its MX record at the edge and remove the others";
const REVERSE_4_FAILS: &str = "FAIL  reverse DNS, IPv4: an address is missing or has no name that leads back to it; set reverse DNS at the provider of the edge";
const REVERSE_6_FAILS: &str = "FAIL  reverse DNS, IPv6: an address is missing or has no name that leads back to it; set reverse DNS at the provider of the edge";
const SPF_FAILS: &str = "FAIL  SPF: the record is missing or wrong, needs more than 10 lookups, or does not allow every address of the edge";
const DMARC_FAILS: &str =
    "FAIL  DMARC: no usable policy record was found; add one at _dmarc under the domain";
const ZEN_FAILS: &str =
    "FAIL  Spamhaus ZEN: the edge is listed; ask the list for removal, or use another address";
const BARRACUDA_FAILS: &str =
    "FAIL  Barracuda: the edge is listed; ask the list for removal, or use another address";
const SPAMCOP_FAILS: &str =
    "FAIL  SpamCop: the edge is listed; ask the list for removal, or use another address";
const NO_IPV6: &str = "NOT CHECKED  reverse DNS, IPv6: no IPv6 address was given";

const EDGE_4: &str = "192.0.2.25";
const EDGE_6: &str = "2001:db8::25";
const STRANGER_4: &str = "198.51.100.7";
const STRANGER_6: &str = "2001:db8:ffff::7";

/// The name of a line with facts, as the report writes it.
fn name(line: usize) -> &'static str {
    match line {
        MX => "MX home.example",
        REVERSE_4 => "reverse DNS, IPv4",
        REVERSE_6 => "reverse DNS, IPv6",
        SPF => "SPF",
        DMARC => "DMARC",
        ZEN => "Spamhaus ZEN",
        BARRACUDA => "Barracuda",
        SPAMCOP => "SpamCop",
        _ => panic!("line {line} has no facts"),
    }
}

fn no_answer(line: usize) -> String {
    let name = name(line);
    format!("FAIL  {name}: no usable answer; check the resolver and try again")
}

fn limit(line: usize) -> String {
    let name = name(line);
    format!("FAIL  {name}: there is more to look up than this check allows")
}

fn bad_list(line: usize) -> String {
    let name = name(line);
    format!("FAIL  {name}: no usable answer from this list; check its zone and the resolver")
}

fn no_zone(line: usize) -> String {
    let name = name(line);
    format!("NOT CHECKED  {name}: no zone was given for this list")
}

fn ip(address: &str) -> IpAddr {
    address.parse().unwrap()
}

fn domain(name: &str) -> DomainName {
    DomainName::parse(name).unwrap()
}

fn passing_options() -> Options {
    Options {
        domain: domain("home.example"),
        edge_ipv4: EDGE_4.parse().unwrap(),
        edge_ipv6: Some(EDGE_6.parse().unwrap()),
        resolver: ip("192.0.2.53"),
        dnsbl_zen: Some(domain("zen.example")),
        dnsbl_barracuda: Some(domain("barracuda.example")),
        dnsbl_spamcop: Some(domain("spamcop.example")),
    }
}

fn without_ipv6() -> Options {
    Options {
        edge_ipv6: None,
        ..passing_options()
    }
}

fn passing_facts() -> Facts {
    Facts {
        mx: Ok(vec![vec![ip(EDGE_4), ip(EDGE_6)]]),
        reverse_ipv4: Ok(vec![ip(EDGE_4)]),
        reverse_ipv6: Ok(vec![ip(EDGE_6)]),
        spf: Ok(true),
        dmarc: Ok(true),
        listed: [Ok(false); 3],
    }
}

/// The names are all different, so that each question belongs to one check.
fn passing_zone() -> FakeDns {
    FakeDns::default()
        .with("MX home.example.", Reply::Mx(vec!["mx.home.example."]))
        .with("A mx.home.example.", Reply::A(vec![EDGE_4]))
        .with("AAAA mx.home.example.", Reply::Aaaa(vec![EDGE_6]))
        .with("PTR 192.0.2.25", Reply::Ptr(vec!["edge.home.example."]))
        .with("A edge.home.example.", Reply::A(vec![EDGE_4]))
        .with("PTR 2001:db8::25", Reply::Ptr(vec!["edge.home.example."]))
        .with("AAAA edge.home.example.", Reply::Aaaa(vec![EDGE_6]))
        .with("TXT home.example.", txt("v=spf1 a:out.home.example -all"))
        .with("A out.home.example.", Reply::A(vec![EDGE_4]))
        .with("AAAA out.home.example.", Reply::Aaaa(vec![EDGE_6]))
        .with("TXT _dmarc.home.example.", txt("v=DMARC1; p=reject"))
        .with("A 2.0.0.127.zen.example.", Reply::A(vec!["127.0.0.2"]))
        .with(
            "A 2.0.0.127.barracuda.example.",
            Reply::A(vec!["127.0.0.2"]),
        )
        .with("A 2.0.0.127.spamcop.example.", Reply::A(vec!["127.0.0.2"]))
}

/// What a run asks in the passing zone, in order, written out by hand.
const PASSING_QUESTIONS: [(&str, usize); 25] = [
    ("MX home.example.", MX),
    ("A mx.home.example.", MX),
    ("AAAA mx.home.example.", MX),
    ("PTR 192.0.2.25", REVERSE_4),
    ("A edge.home.example.", REVERSE_4),
    ("PTR 2001:db8::25", REVERSE_6),
    ("AAAA edge.home.example.", REVERSE_6),
    ("TXT home.example.", SPF),
    ("A out.home.example.", SPF),
    ("TXT home.example.", SPF),
    ("AAAA out.home.example.", SPF),
    ("TXT _dmarc.home.example.", DMARC),
    // The walk goes on to find the organisation that the sender's domain belongs to.
    ("TXT _dmarc.example.", DMARC),
    ("A 2.0.0.127.zen.example.", ZEN),
    ("A 1.0.0.127.zen.example.", ZEN),
    ("A 25.2.0.192.zen.example.", ZEN),
    (
        "A 5.2.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.zen.example.",
        ZEN,
    ),
    ("A 2.0.0.127.barracuda.example.", BARRACUDA),
    ("A 1.0.0.127.barracuda.example.", BARRACUDA),
    ("A 25.2.0.192.barracuda.example.", BARRACUDA),
    (
        "A 5.2.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.barracuda.example.",
        BARRACUDA,
    ),
    ("A 2.0.0.127.spamcop.example.", SPAMCOP),
    ("A 1.0.0.127.spamcop.example.", SPAMCOP),
    ("A 25.2.0.192.spamcop.example.", SPAMCOP),
    (
        "A 5.2.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.spamcop.example.",
        SPAMCOP,
    ),
];

fn txt(record: &str) -> Reply {
    Reply::Txt(vec![record.to_owned()])
}

/// The report for these facts.
fn judged(options: &Options, facts: &Facts) -> String {
    let mut out = Vec::new();
    write_report(&mut out, &options.domain, &judge(options, facts)).unwrap();
    String::from_utf8(out).unwrap()
}

/// All three steps after the arguments.
fn report(options: &Options, dns: &FakeDns) -> String {
    judged(options, &wait(gather(options, dns, dns)).unwrap())
}

/// The report is the passing one but for these lines.
#[track_caller]
fn assert_changes(report: &str, changes: &[(usize, &str)]) {
    let mut expected: Vec<&str> = PASSING.lines().collect();
    for (number, line) in changes {
        expected[number - 1] = line;
    }
    assert_eq!(report.lines().collect::<Vec<_>>(), expected);
}
