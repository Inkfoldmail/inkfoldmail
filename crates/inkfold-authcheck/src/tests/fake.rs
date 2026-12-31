//! The resolver of the tests, and what runs the operations on it. The fuzz targets use this file too, so
//! it knows the public operations only: `ResponseCode` and `refusal` come from the module above.

use super::{ResponseCode, refusal};
use crate::{
    Answer, Checker, Clock, Envelope, Limits, Question, Records, Resolver, Results, Spf,
    TextLimits, write_header,
};
use std::net::IpAddr;
use std::pin::pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

/// The time the tests pass in. The library reads its own clock.
pub(crate) const NOW: u64 = 1_800_000_000;

/// What the fake says to one question.
#[derive(Clone, Debug)]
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
    /// No answer within the limit.
    Silent,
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
        let (mut txt, mut mx, mut a, mut aaaa, mut ptr) = (vec![], vec![], vec![], vec![], vec![]);
        for reply in self.at(name) {
            match reply.clone() {
                Reply::Code(rcode) => return refusal(rcode),
                Reply::Txt(record) => txt.push(record),
                Reply::Mx(preference, host) => mx.push((preference, host)),
                Reply::A(address) => a.push(address.parse().unwrap()),
                Reply::Aaaa(address) => aaaa.push(address.parse().unwrap()),
                Reply::Ptr(host) => ptr.push(host),
                _ => {}
            }
        }
        match kind {
            "TXT" if !txt.is_empty() => return Answer::Records(Records::Txt(txt)),
            "MX" if !mx.is_empty() => return Answer::Records(Records::Mx(mx)),
            "A" if !a.is_empty() => return Answer::Records(Records::A(a)),
            "AAAA" if !aaaa.is_empty() => return Answer::Records(Records::Aaaa(aaaa)),
            "PTR" if !ptr.is_empty() => return Answer::Records(Records::Ptr(ptr)),
            _ => {}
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
            Question::Caa(name) => ("CAA", name.to_owned()),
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

pub(crate) fn reverse(address: IpAddr) -> String {
    match address {
        IpAddr::V4(address) => {
            let [a, b, c, d] = address.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa.")
        }
        IpAddr::V6(address) => {
            let digits = format!("{:032x}", u128::from(address));
            digits
                .chars()
                .rev()
                .fold(String::new(), |name, digit| name + &format!("{digit}."))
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
    all_answers: 1 << 24,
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

pub(crate) const ED25519_RECORD: &str =
    "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";

pub(crate) const PLAIN: &str = "From: Joe <joe@bank.example>\r\nSubject: hello\r\n\r\nHi.\r\n";

/// The key of `signed` and a DMARC record that wants refusal.
pub(crate) fn bank() -> FakeDns {
    FakeDns::new([
        ("s._domainkey.bank.example", txt(ED25519_RECORD)),
        ("_dmarc.bank.example", txt("v=DMARC1; p=reject")),
    ])
}
