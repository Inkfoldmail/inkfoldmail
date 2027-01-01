//! The resolver of the product against a DNS server on loopback, with real sockets. The server answers from the zone
//! of the [`Fake`], so the two must agree.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use hickory_resolver::proto::op::{Message, ResponseCode};
use hickory_resolver::proto::rr::rdata::{A, AAAA, CNAME, MX, TXT};
use hickory_resolver::proto::rr::{Name, RData, Record as Reply, RecordType};
use inkfold_testkit::{Answer as Said, Question, Record, Records};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

use super::*;

/// Queries over UDP and over TCP.
type Count = Arc<[AtomicUsize; 2]>;

/// A UDP answer longer than this comes cut short.
const UDP: usize = 512;

fn name(text: &str) -> Name {
    let mut name = Name::from_ascii(text).unwrap();
    name.set_fqdn(true);
    name
}

/// The reply to one query, or none.
fn reply(fake: &Fake, query: &[u8], tcp: bool) -> Option<Vec<u8>> {
    let query = Message::from_vec(query).unwrap();
    let asked = query.queries[0].clone();
    let owner = asked.name().clone();
    let text = bare(&owner.to_ascii()).to_owned();
    let mut message = Message::response(query.metadata.id, query.metadata.op_code);
    message.add_query(asked.clone());
    // A recursive server is no use to a question that does not ask for recursion.
    if !query.metadata.recursion_desired {
        message.metadata.response_code = ResponseCode::Refused;
        return Some(message.to_vec().unwrap());
    }
    let add = |message: &mut Message, data| {
        message.add_answer(Reply::from_rdata(owner.clone(), 60, data));
    };
    if let Some(target) = fake.alias(&text) {
        // The target's records are left out: the one who asks has to see the alias.
        add(&mut message, RData::CNAME(CNAME(name(&target))));
        return Some(message.to_vec().unwrap());
    }
    let question = match asked.query_type() {
        RecordType::MX => Question::Mx(text),
        RecordType::A => Question::A(text),
        RecordType::AAAA => Question::Aaaa(text),
        _ => Question::Txt(text),
    };
    match fake.dns.ask(question, Duration::from_secs(5)) {
        Said::Records(Records::Mx(records)) => {
            for (preference, host) in records {
                let host = if host == "." {
                    Name::root()
                } else {
                    name(&host)
                };
                add(&mut message, RData::MX(MX::new(preference, host)));
            }
        }
        Said::Records(Records::A(records)) => {
            for address in records {
                add(&mut message, RData::A(A(address)));
            }
        }
        Said::Records(Records::Aaaa(records)) => {
            for address in records {
                add(&mut message, RData::AAAA(AAAA(address)));
            }
        }
        Said::Records(Records::Txt(records)) => {
            for text in records {
                add(
                    &mut message,
                    RData::TXT(TXT::try_new(text.chunks(255)).unwrap()),
                );
            }
        }
        Said::Records(Records::Ptr(_)) => unreachable!("never asked"),
        Said::NoSuchName => message.metadata.response_code = ResponseCode::NXDomain,
        Said::NoData => {}
        Said::Code(_) => message.metadata.response_code = ResponseCode::ServFail,
        Said::NoAnswer | Said::Hangs => return None,
    }
    let bytes = message.to_vec().unwrap();
    if tcp || bytes.len() <= UDP {
        return Some(bytes);
    }
    message.metadata.truncation = true;
    message.answers.clear();
    Some(message.to_vec().unwrap())
}

async fn serve(fake: Fake) -> (SocketAddr, Count) {
    let (udp, tcp) = loop {
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        if let Ok(tcp) = TcpListener::bind(udp.local_addr().unwrap()).await {
            break (udp, tcp);
        }
    };
    let address = udp.local_addr().unwrap();
    let count = Count::default();
    let (counted, zone) = (Arc::clone(&count), fake.clone());
    tokio::spawn(async move {
        let mut query = [0; 512];
        loop {
            let (length, peer) = udp.recv_from(&mut query).await.unwrap();
            counted[0].fetch_add(1, Ordering::Relaxed);
            if let Some(answer) = reply(&zone, &query[..length], false) {
                udp.send_to(&answer, peer).await.unwrap();
            }
        }
    });
    let counted = Arc::clone(&count);
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = tcp.accept().await.unwrap();
            let (counted, zone) = (Arc::clone(&counted), fake.clone());
            tokio::spawn(async move {
                while let Ok(length) = stream.read_u16().await {
                    let mut query = vec![0; length.into()];
                    stream.read_exact(&mut query).await.unwrap();
                    counted[1].fetch_add(1, Ordering::Relaxed);
                    let answer = reply(&zone, &query, true).unwrap();
                    let length = u16::try_from(answer.len()).unwrap().to_be_bytes();
                    stream
                        .write_all(&[&length[..], &answer].concat())
                        .await
                        .unwrap();
                }
            });
        }
    });
    (address, count)
}

fn counts(count: &Count) -> [usize; 2] {
    [0, 1].map(|at| count[at].load(Ordering::Relaxed))
}

/// TXT strings joined, since the fake knows a record as one run of bytes and the wire as strings.
fn joined(answer: Answer<Txt>) -> Answer<Vec<u8>> {
    match answer {
        Answer::Records(records) => Answer::Records(records.iter().map(|r| r.concat()).collect()),
        Answer::NoRecords => Answer::NoRecords,
        Answer::NoSuchName => Answer::NoSuchName,
        Answer::Alias(target) => Answer::Alias(bare(&target).to_owned()),
        Answer::LookupError => Answer::LookupError,
    }
}

/// The names of an answer without their final dot: the wire has it, the zone has not.
fn plain(answer: Answer<Mx>) -> Answer<Mx> {
    match answer {
        Answer::Records(records) => Answer::Records(
            records
                .into_iter()
                .map(|mx| Mx {
                    preference: mx.preference,
                    host: bare(&mx.host).to_owned(),
                })
                .collect(),
        ),
        Answer::Alias(target) => Answer::Alias(bare(&target).to_owned()),
        other => other,
    }
}

fn no_dot<T>(answer: Answer<T>) -> Answer<T> {
    match answer {
        Answer::Alias(target) => Answer::Alias(bare(&target).to_owned()),
        other => other,
    }
}

fn zone() -> Vec<(String, Record)> {
    vec![
        mx(10, "mx1.example.org"),
        mx(20, "mx2.example.org"),
        a("mx1.example.org", "198.41.1.1"),
        aaaa("mx1.example.org", "2a00::1"),
        txt("text.example.org", b"v=STSv1; id=1"),
        alias("alias.example.org", "mx1.example.org"),
        empty("empty.example.org"),
        code("broken.example.org"),
    ]
}

#[test]
fn the_resolver_and_the_fake_agree() {
    let names = [
        DOMAIN,
        "mx1.example.org",
        "text.example.org",
        "alias.example.org",
        "empty.example.org",
        "broken.example.org",
        "missing.example.org",
    ];
    run(async {
        let fake = Fake::new(zone());
        let (address, _) = serve(fake.clone()).await;
        let resolver = DnsResolver::new(address).unwrap();
        let mut kinds = std::collections::BTreeSet::new();
        for name in names {
            let real = plain(resolver.mx(name).await);
            kinds.insert(format!("{real:?}"));
            assert!(real == plain(fake.mx(name).await), "MX {name}");
            let real = no_dot(resolver.a(name).await);
            assert!(real == no_dot(fake.a(name).await), "A {name}");
            let real = no_dot(resolver.aaaa(name).await);
            assert!(real == no_dot(fake.aaaa(name).await), "AAAA {name}");
            let real = joined(resolver.txt(name).await);
            assert!(real == joined(fake.txt(name).await), "TXT {name}");
        }
        // Every kind of answer was there.
        assert_eq!(kinds.len(), 5, "{kinds:?}");
    });
}

#[test]
fn an_alias_is_one_question_and_no_second() {
    run(async {
        let (address, count) = serve(Fake::new(zone())).await;
        let resolver = DnsResolver::new(address).unwrap();
        let answer = no_dot(resolver.a("alias.example.org").await);
        assert_eq!(answer, Answer::Alias("mx1.example.org".into()));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(counts(&count), [1, 0]);
    });
}

#[test]
fn no_answer_is_asked_twice_and_is_a_lookup_error() {
    run(async {
        let silent = vec![("silent.example.org".to_owned(), Record::Silent)];
        let (address, count) = serve(Fake::new(silent)).await;
        let resolver = DnsResolver::with_try_time(address, Duration::from_millis(300)).unwrap();
        let started = std::time::Instant::now();
        let answer = resolver.a("silent.example.org").await;
        assert_eq!(answer, Answer::LookupError);
        // The count holds for the short try time of this test.
        assert_eq!(counts(&count), [2, 0]);
        assert!(started.elapsed() >= Duration::from_millis(500));
    });
}

/// A server that takes the question and closes nothing: the bound of the question ends it.
#[test]
fn a_hang_is_a_lookup_error() {
    run(async {
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let resolver =
            DnsResolver::with_try_time(udp.local_addr().unwrap(), Duration::from_millis(100))
                .unwrap();
        let limit = Duration::from_secs(5);
        let answer = tokio::time::timeout(limit, resolver.mx(DOMAIN)).await;
        assert_eq!(answer, Ok(Answer::LookupError));
    });
}

#[test]
fn an_answer_cut_short_is_asked_again_over_tcp() {
    run(async {
        let long = vec![b'a'; 1000];
        let (address, count) = serve(Fake::new(vec![txt("long.example.org", &long)])).await;
        let resolver = DnsResolver::new(address).unwrap();
        let answer = joined(resolver.txt("long.example.org").await);
        assert_eq!(answer, Answer::Records(vec![long]));
        assert_eq!(counts(&count), [1, 1]);
    });
}

/// SERVFAIL and a name that cannot be asked are lookup errors, never "nothing there".
#[test]
fn errors_are_not_empty_answers() {
    run(async {
        let (address, count) = serve(Fake::new(zone())).await;
        let resolver = DnsResolver::new(address).unwrap();
        assert_eq!(resolver.mx("broken.example.org").await, Answer::LookupError);
        let before = counts(&count);
        let label = format!("{}.example.org", "a".repeat(64));
        assert_eq!(resolver.mx(&label).await, Answer::LookupError);
        assert_eq!(counts(&count), before);
    });
}

/// A record that is not at the name asked for says nothing about it.
#[test]
fn only_records_of_the_name_and_type_count() {
    let asked = name("host.example.org");
    let other = Reply::from_rdata(
        name("other.example.org"),
        60,
        RData::A(A(Ipv4Addr::new(198, 41, 1, 1))),
    );
    let kind = RecordType::A;
    let answers = [other];
    for (code, expected) in [
        (ResponseCode::NoError, Answer::NoRecords),
        (ResponseCode::NXDomain, Answer::NoSuchName),
        (ResponseCode::Refused, Answer::LookupError),
    ] {
        assert_eq!(classify(&asked, kind, code, &answers), expected);
    }
    // An alias of the name comes before the code.
    let alias = Reply::from_rdata(
        name("HOST.example.org"),
        60,
        RData::CNAME(CNAME(name("real.example.org"))),
    );
    let answer = classify(&asked, kind, ResponseCode::NXDomain, &[alias]);
    assert_eq!(answer, Answer::Alias("real.example.org.".into()));
}
