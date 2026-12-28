//! Tests at the public operations. No test opens a socket: DNS is the table in `FakeDns`.

mod caps;
mod dkim;
mod dmarc;
mod failures;
mod header;
mod properties;
mod seam;
mod spf;
mod suites;

use crate::*;
use mail_auth::crypto::{Ed25519Key, RsaKey, Sha256};
use mail_auth::dkim::DkimSigner;
use mail_auth::headers::HeaderWriter;
use mail_auth::hickory_resolver::net::{DnsError, NetError};
use mail_auth::hickory_resolver::proto::op::ResponseCode;
use std::collections::HashSet;
use std::net::IpAddr;
use std::pin::pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

pub(crate) const RFC_8463: &str =
    include_str!("../../../../vectors/third-party/authcheck/rfc8463.txt");
/// The time the tests pass in. The library reads its own clock.
pub(crate) const NOW: u64 = 1_800_000_000;

/// What the fake says to one question.
#[derive(Clone)]
pub(crate) enum Reply {
    Txt(Vec<u8>),
    Mx(u16, String),
    A(String),
    Aaaa(String),
    Ptr(String),
    Cname(String),
    /// The name exists. Nothing more is known of it.
    Empty,
    /// An error code from the resolver, for any type.
    Code(ResponseCode),
    /// The same, for one type.
    CodeFor(&'static str, ResponseCode),
    /// No answer within the limit, for any type.
    Silent,
    SilentFor(&'static str),
}

pub(crate) const SERVFAIL: Reply = Reply::Code(ResponseCode::ServFail);
pub(crate) const REFUSED: Reply = Reply::Code(ResponseCode::Refused);

/// A small table of names, a count of the questions, and a clock that only questions move.
#[derive(Default)]
pub(crate) struct FakeDns {
    pub(crate) zone: Vec<(String, Reply)>,
    pub(crate) asked: Mutex<Vec<String>>,
    /// How long each answer takes, in milliseconds.
    pub(crate) delay: u64,
    pub(crate) clock: AtomicU64,
    /// The question, counted from 0, that never completes.
    pub(crate) hangs_at: Option<usize>,
}

impl FakeDns {
    pub(crate) fn new<const N: usize>(zone: [(&str, Reply); N]) -> Self {
        let zone = zone
            .into_iter()
            .map(|(name, reply)| (name.to_owned(), reply))
            .collect();
        Self {
            zone,
            ..Self::default()
        }
    }

    pub(crate) fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }

    pub(crate) fn walk_questions(&self) -> usize {
        self.asked()
            .iter()
            .filter(|question| question.starts_with("TXT _dmarc."))
            .count()
    }

    fn at<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Reply> {
        self.zone
            .iter()
            .filter(move |(known, _)| known.eq_ignore_ascii_case(name))
            .map(|(_, r)| r)
    }

    fn answer(&self, kind: &'static str, name: &str, hops: usize) -> Answer {
        let name = name.strip_suffix('.').unwrap_or(name);
        let code = |code| crate::hickory::failure(&NetError::Dns(DnsError::ResponseCode(code)));
        let (mut txt, mut mx, mut a, mut aaaa, mut ptr) = (vec![], vec![], vec![], vec![], vec![]);
        for reply in self.at(name) {
            match reply.clone() {
                Reply::Code(rcode) => return code(rcode),
                Reply::CodeFor(only, rcode) if only == kind => return code(rcode),
                Reply::SilentFor(only) if only == kind => return Answer::NoAnswer,
                Reply::Txt(record) => txt.push(record),
                Reply::Mx(preference, host) => mx.push((preference, host)),
                Reply::A(address) => a.push(address.parse().unwrap()),
                Reply::Aaaa(address) => aaaa.push(address.parse().unwrap()),
                Reply::Ptr(host) => ptr.push(host),
                _ => {}
            }
        }
        let records = match kind {
            "TXT" => Records::Txt(txt),
            "MX" => Records::Mx(mx),
            "A" => Records::A(a),
            "AAAA" => Records::Aaaa(aaaa),
            _ => Records::Ptr(ptr),
        };
        if records.count() > 0 {
            return Answer::Records(records);
        }
        for reply in self.at(name) {
            match reply {
                Reply::Cname(target) if hops < 10 => return self.answer(kind, target, hops + 1),
                Reply::Silent => return Answer::NoAnswer,
                _ => {}
            }
        }
        let suffix = format!(".{}", name.to_lowercase());
        let exists = self.at(name).next().is_some()
            || self
                .zone
                .iter()
                .any(|(known, _)| known.to_lowercase().ends_with(&suffix));
        if exists {
            Answer::NoData
        } else {
            Answer::NoSuchName
        }
    }
}

impl Resolver for &FakeDns {
    async fn resolve(&self, question: Question<'_>, limit: Duration) -> Answer {
        let (kind, name) = match question {
            Question::Txt(name) => ("TXT", name.to_owned()),
            Question::Mx(name) => ("MX", name.to_owned()),
            Question::A(name) => ("A", name.to_owned()),
            Question::Aaaa(name) => ("AAAA", name.to_owned()),
            Question::Ptr(address) => ("PTR", reverse(address)),
        };
        let number = {
            let mut asked = self.asked.lock().unwrap();
            asked.push(format!("{kind} {name}"));
            asked.len() - 1
        };
        if self.hangs_at == Some(number) {
            std::future::pending::<()>().await;
        }
        let limit = u64::try_from(limit.as_millis()).unwrap();
        self.clock
            .fetch_add(self.delay.min(limit), Ordering::Relaxed);
        if self.delay > limit {
            Answer::NoAnswer
        } else {
            self.answer(kind, &name, 0)
        }
    }
}

impl Clock for &FakeDns {
    fn now(&self) -> Duration {
        Duration::from_millis(self.clock.load(Ordering::Relaxed))
    }
}

fn reverse(address: IpAddr) -> String {
    match address {
        IpAddr::V4(address) => {
            let [a, b, c, d] = address.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa.")
        }
        IpAddr::V6(address) => {
            let digits: Vec<char> = format!("{:032x}", u128::from(address))
                .chars()
                .rev()
                .collect();
            digits
                .iter()
                .map(|digit| format!("{digit}."))
                .collect::<String>()
                + "ip6.arpa."
        }
    }
}

pub(crate) fn txt(record: &str) -> Reply {
    Reply::Txt(record.into())
}

pub(crate) fn a(address: &str) -> Reply {
    Reply::A(address.into())
}

/// Far above anything a test needs, unless the test sets one.
pub(crate) const WIDE: Limits = Limits {
    queries: 1000,
    signatures: 1000,
    query_time: Duration::from_secs(5),
    total_time: Duration::from_secs(1000),
    answer_bytes: 65_536,
    answer_records: 1000,
    header_bytes: 1 << 20,
    from_bytes: 1 << 16,
};

pub(crate) const TEXT: TextLimits = TextLimits {
    bytes: 1 << 20,
    items: 1000,
    depth: 10,
};

pub(crate) fn wait<F: Future>(future: F) -> F::Output {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("the fake resolver never waits"),
    }
}

/// Who connects, in most tests.
pub(crate) const CLIENT: &str = "192.0.2.1";

pub(crate) fn envelope<'a>(client: &str, helo: &'a str, sender: &'a str) -> Envelope<'a> {
    Envelope {
        client: client.parse().unwrap(),
        helo,
        sender,
        receiver: "receiver.example",
    }
}

/// Operation 1 alone.
pub(crate) fn spf(dns: &FakeDns, client: &str, helo: &str, sender: &str, limits: Limits) -> Spf {
    let checker = Checker::new(dns, dns).unwrap();
    wait(checker.check_envelope(envelope(client, helo, sender), limits))
        .spf()
        .clone()
}

/// Both operations, for a sender with no SPF record unless the zone has one.
pub(crate) fn check(dns: &FakeDns, message: &[u8]) -> Results {
    check_with(dns, message, WIDE)
}

pub(crate) fn check_with(dns: &FakeDns, message: &[u8], limits: Limits) -> Results {
    check_from(dns, "sender@bounce.example", message, limits)
}

pub(crate) fn check_from(dns: &FakeDns, sender: &str, message: &[u8], limits: Limits) -> Results {
    let checker = Checker::new(dns, dns).unwrap();
    let first = wait(checker.check_envelope(envelope(CLIENT, "mx.example", sender), limits));
    let mut second = checker.start_message(first, NOW);
    second.write(message);
    wait(second.finish())
}

pub(crate) fn header(results: &Results) -> String {
    write_header(results, "mx.inkfold.example", TEXT).unwrap()
}

/// The lines of the RFC between two marks, without the page breaks.
fn rfc_lines<'a>(from: &str, to: &str) -> Vec<&'a str> {
    RFC_8463
        .lines()
        .skip_while(|line| !line.contains(from))
        .skip(1)
        .take_while(|line| !line.contains(to))
        .collect()
}

pub(crate) fn decode(text: &str) -> Vec<u8> {
    crate::tags::base64(text.as_bytes()).unwrap()
}

/// The RSA key printed in RFC 8463, A.1. It is public and protects nothing.
fn rsa_key() -> RsaKey<Sha256> {
    let der = decode(&rfc_lines("BEGIN RSA PRIVATE KEY", "END RSA PRIVATE KEY").concat());
    RsaKey::from_key_der(der.as_slice().try_into().unwrap()).unwrap()
}

fn ed25519_key() -> Ed25519Key {
    let seed = decode("nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A=");
    let public = decode("11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=");
    assert!(RFC_8463.contains("nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A="));
    Ed25519Key::from_seed_and_public_key(&seed, &public).unwrap()
}

pub(crate) const ED25519_RECORD: &str =
    "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";

pub(crate) fn rsa_record() -> String {
    use base64_text as encode;
    format!("v=DKIM1; k=rsa; p={}", encode(&rsa_key().public_key()))
}

fn base64_text(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::new();
    for group in bytes.chunks(3) {
        let bits = (0..3).fold(0, |bits, i| {
            bits << 8 | u32::from(*group.get(i).unwrap_or(&0))
        });
        for place in 0..4 {
            let digit = (bits >> (18 - 6 * place)) as usize & 63;
            text.push(if place > group.len() {
                '='
            } else {
                char::from(ALPHABET[digit])
            });
        }
    }
    text
}

/// A `DKIM-Signature` field of this domain, selector `s`, over `From` and `Subject`, with Ed25519.
pub(crate) fn sign(domain: &str, message: &str) -> String {
    let signer = DkimSigner::from_key(ed25519_key())
        .domain(domain)
        .selector("s");
    signer
        .headers(["From", "Subject"])
        .sign(message.as_bytes())
        .unwrap()
        .to_header()
}

pub(crate) fn sign_rsa(domain: &str, message: &str) -> String {
    let signer = DkimSigner::from_key(rsa_key()).domain(domain).selector("s");
    signer
        .headers(["From", "Subject"])
        .sign(message.as_bytes())
        .unwrap()
        .to_header()
}

pub(crate) const PLAIN: &str = "From: Joe <joe@bank.example>\r\nSubject: hello\r\n\r\nHi.\r\n";

/// `PLAIN`, signed by its own domain.
pub(crate) fn signed() -> String {
    sign("bank.example", PLAIN) + PLAIN
}

/// The key of `signed` and a DMARC record that wants refusal.
pub(crate) fn bank() -> FakeDns {
    FakeDns::new([
        ("s._domainkey.bank.example", txt(ED25519_RECORD)),
        ("_dmarc.bank.example", txt("v=DMARC1; p=reject")),
    ])
}

/// The distinct domains a walk can start from: the `From` domain, that of SPF, and each `d=`.
pub(crate) fn walked_domains(results: &Results) -> usize {
    let mut domains: HashSet<&str> = results
        .dkim
        .iter()
        .map(|dkim| dkim.domain.as_str())
        .collect();
    domains.insert(results.spf.domain.as_str());
    domains.insert(results.dmarc.domain.as_str());
    domains.len()
}
