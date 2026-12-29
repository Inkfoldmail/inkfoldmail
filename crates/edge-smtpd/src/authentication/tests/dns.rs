//! The product's resolver against a DNS server on loopback, with real sockets and the real clock (owed by card
//! T10). The server knows fixed bytes only, written after RFC 1035, section 4.

use std::net::SocketAddr;
use std::sync::OnceLock;
use std::time::Instant;

use inkfold_authcheck::{HickoryResolver, MonotonicClock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use super::*;
use crate::listener::listen;
use crate::session::tests::log;

/// The question section of a query, and the answer over UDP and over TCP: each a whole message without its ID,
/// which is that of the query. An empty answer is never sent.
struct Entry {
    question: &'static [u8],
    udp: &'static [u8],
    tcp: &'static [u8],
}

const fn udp(question: &'static [u8], udp: &'static [u8]) -> Entry {
    let tcp = b"";
    Entry { question, udp, tcp }
}

// The header after its ID: the flags (0x8180 is an answer, 0x8380 one that was cut short; the last four bits are
// the code), then how many questions, answers, authorities and additional records. `\xc0\x0c` is the name in the
// question. A record is a name, a type (1 A, 5 CNAME, 16 TXT), the class 1, 60 seconds, and a length with its data.

const FOUND: Entry = udp(
    b"\x05found\x07example\0\0\x10\0\x01",
    b"\x81\x80\0\x01\0\x01\0\0\0\0\x05found\x07example\0\0\x10\0\x01\
      \xc0\x0c\0\x10\0\x01\0\0\0\x3c\0\x0c\x0bv=spf1 -all",
);
const NO_SUCH_NAME: Entry = udp(
    b"\x07missing\x07example\0\0\x10\0\x01",
    b"\x81\x83\0\x01\0\0\0\0\0\0\x07missing\x07example\0\0\x10\0\x01",
);
const NO_DATA: Entry = udp(
    b"\x05empty\x07example\0\0\x10\0\x01",
    b"\x81\x80\0\x01\0\0\0\0\0\0\x05empty\x07example\0\0\x10\0\x01",
);
const SERVFAIL: Entry = udp(
    b"\x06broken\x07example\0\0\x10\0\x01",
    b"\x81\x82\0\x01\0\0\0\0\0\0\x06broken\x07example\0\0\x10\0\x01",
);
const SILENT: Entry = udp(b"\x06silent\x07example\0\0\x10\0\x01", b"");
const CUT_SHORT: Entry = Entry {
    question: b"\x04long\x07example\0\0\x10\0\x01",
    udp: b"\x83\x80\0\x01\0\0\0\0\0\0\x04long\x07example\0\0\x10\0\x01",
    // Two pieces, which belong together.
    tcp: b"\x81\x80\0\x01\0\x01\0\0\0\0\x04long\x07example\0\0\x10\0\x01\
           \xc0\x0c\0\x10\0\x01\0\0\0\x3c\0\x0d\x07v=spf1 \x04-all",
};
const ALIAS: Entry = udp(
    b"\x05alias\x07example\0\0\x01\0\x01",
    b"\x81\x80\0\x01\0\x02\0\0\0\0\x05alias\x07example\0\0\x01\0\x01\
      \xc0\x0c\0\x05\0\x01\0\0\0\x3c\0\x0e\x04real\x07example\0\
      \x04real\x07example\0\0\x01\0\x01\0\0\0\x3c\0\x04\xc0\0\x02\x07",
);

// What the message of RFC 8463 needs from 127.0.0.1.
const SENDER: Entry = udp(
    b"\x08football\x07example\x03com\0\0\x10\0\x01",
    b"\x81\x80\0\x01\0\x01\0\0\0\0\x08football\x07example\x03com\0\0\x10\0\x01\
      \xc0\x0c\0\x10\0\x01\0\0\0\x3c\0\x1a\x19v=spf1 ip4:127.0.0.1 -all",
);
const ED25519_KEY: Entry = udp(
    b"\x08brisbane\x0a_domainkey\x08football\x07example\x03com\0\0\x10\0\x01",
    b"\x81\x80\0\x01\0\x01\0\0\0\0\
      \x08brisbane\x0a_domainkey\x08football\x07example\x03com\0\0\x10\0\x01\
      \xc0\x0c\0\x10\0\x01\0\0\0\x3c\0\x43\
      \x42v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=",
);
const NO_RSA_KEY: Entry = udp(
    b"\x04test\x0a_domainkey\x08football\x07example\x03com\0\0\x10\0\x01",
    b"\x81\x83\0\x01\0\0\0\0\0\0\
      \x04test\x0a_domainkey\x08football\x07example\x03com\0\0\x10\0\x01",
);
const DMARC: Entry = udp(
    b"\x06_dmarc\x08football\x07example\x03com\0\0\x10\0\x01",
    b"\x81\x80\0\x01\0\x01\0\0\0\0\x06_dmarc\x08football\x07example\x03com\0\0\x10\0\x01\
      \xc0\x0c\0\x10\0\x01\0\0\0\x3c\0\x1a\x19v=DMARC1; p=reject; psd=n",
);

static TABLE: [Entry; 11] = [
    FOUND,
    NO_SUCH_NAME,
    NO_DATA,
    SERVFAIL,
    SILENT,
    CUT_SHORT,
    ALIAS,
    SENDER,
    ED25519_KEY,
    NO_RSA_KEY,
    DMARC,
];

/// How many queries came over UDP and over TCP.
pub type Count = Arc<[AtomicUsize; 2]>;

/// What a server says to a query, over TCP or not. Nothing is sent if it is empty.
type Say = fn(&[u8], bool) -> Vec<u8>;

fn from_the_table(query: &[u8], tcp: bool) -> Vec<u8> {
    let entry = TABLE
        .iter()
        .find(|entry| query[12..].starts_with(entry.question));
    let entry = entry.unwrap_or_else(|| panic!("not in the table: {}", query.escape_ascii()));
    let answer = if tcp { entry.tcp } else { entry.udp };
    if answer.is_empty() {
        return Vec::new();
    }
    [&query[..2], answer].concat()
}

async fn answer_tcp(mut stream: TcpStream, say: Say, count: Count) {
    // Until the resolver closes the connection.
    while let Ok(length) = stream.read_u16().await {
        let mut query = vec![0; length.into()];
        stream.read_exact(&mut query).await.unwrap();
        count[1].fetch_add(1, Ordering::Relaxed);
        let answer = say(&query, true);
        let length = u16::try_from(answer.len()).unwrap();
        let framed = [&length.to_be_bytes()[..], &answer].concat();
        stream.write_all(&framed).await.unwrap();
    }
}

/// UDP and TCP on one port, which must be free for both.
async fn bind() -> (UdpSocket, TcpListener) {
    for _ in 0..100 {
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        if let Ok(tcp) = TcpListener::bind(udp.local_addr().unwrap()).await {
            return (udp, tcp);
        }
    }
    panic!("no port is free for both");
}

async fn server() -> (SocketAddr, Count) {
    server_that(from_the_table).await
}

pub async fn server_that(say: Say) -> (SocketAddr, Count) {
    let (udp, tcp) = bind().await;
    let address = udp.local_addr().unwrap();
    let count = Count::default();
    let counted = Arc::clone(&count);
    tokio::spawn(async move {
        loop {
            let (stream, _) = tcp.accept().await.unwrap();
            tokio::spawn(answer_tcp(stream, say, Arc::clone(&counted)));
        }
    });
    let counted = Arc::clone(&count);
    tokio::spawn(async move {
        let mut query = [0; 512];
        loop {
            let (length, peer) = udp.recv_from(&mut query).await.unwrap();
            counted[0].fetch_add(1, Ordering::Relaxed);
            let answer = say(&query[..length], false);
            if !answer.is_empty() {
                udp.send_to(&answer, peer).await.unwrap();
            }
        }
    });
    (address, count)
}

/// On the current-thread runtime. A test that hangs fails.
fn on_loopback<T>(work: impl Future<Output = T>) -> T {
    let mut builder = tokio::runtime::Builder::new_current_thread();
    let runtime = builder.enable_all().build().unwrap();
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_mins(1), work)
            .await
            .unwrap()
    })
}

/// `Answer` has no `Debug`, so that no name is printed.
fn told(answer: Answer) -> String {
    match answer {
        Answer::Records(Records::Txt(texts)) => {
            let texts = texts.iter().map(|text| text.escape_ascii().to_string());
            format!("TXT {:?}", texts.collect::<Vec<_>>())
        }
        Answer::Records(Records::A(addresses)) => format!("A {addresses:?}"),
        Answer::Records(_) => "other records".into(),
        Answer::NoSuchName => "no such name".into(),
        Answer::NoData => "no data".into(),
        Answer::Temporary => "temporary".into(),
        Answer::NoAnswer => "no answer".into(),
    }
}

/// What the resolver makes of one question, and the queries it took over UDP and TCP.
fn ask(question: Question<'_>) -> (String, [usize; 2]) {
    on_loopback(async {
        let (address, count) = server().await;
        let resolver = HickoryResolver::new(address, TRY_TIME, RETRIES).unwrap();
        let answer = resolver.resolve(question, LIMITS.query_time).await;
        let count = [0, 1].map(|at| count[at].load(Ordering::Relaxed));
        (told(answer), count)
    })
}

#[test]
fn an_answer() {
    let found = ask(Question::Txt("found.example."));
    assert_eq!(found, (r#"TXT ["v=spf1 -all"]"#.into(), [1, 0]));
}

#[test]
fn no_such_name() {
    let answer = ask(Question::Txt("missing.example."));
    assert_eq!(answer, ("no such name".into(), [1, 0]));
}

#[test]
fn no_data() {
    let answer = ask(Question::Txt("empty.example."));
    assert_eq!(answer, ("no data".into(), [1, 0]));
}

#[test]
fn servfail() {
    assert_eq!(ask(Question::Txt("broken.example.")).0, "temporary");
}

#[test]
fn an_answer_cut_short_over_udp_comes_whole_over_tcp() {
    let answer = ask(Question::Txt("long.example."));
    assert_eq!(answer, (r#"TXT ["v=spf1 -all"]"#.into(), [1, 1]));
}

#[test]
fn an_alias_in_front_of_the_record() {
    let answer = ask(Question::A("alias.example."));
    assert_eq!(answer, ("A [192.0.2.7]".into(), [1, 0]));
}

#[test]
fn a_name_that_cannot_be_encoded_is_not_asked() {
    let label = format!("{}.example.", "a".repeat(64));
    for name in ["[2001:db8::1].example.", &label] {
        assert_eq!(ask(Question::Txt(name)), ("no answer".into(), [0, 0]));
    }
}

/// Both limits hold: that of the caller for the whole question, and that of the resolver for its tries.
#[test]
fn no_answer_at_all_ends_in_the_time_given() {
    let long = Duration::from_secs(30);
    let short = Duration::from_millis(100);
    for (try_time, limit, least) in [(long, short, short), (short, long, 2 * short)] {
        on_loopback(async {
            let (address, count) = server().await;
            let resolver = HickoryResolver::new(address, try_time, RETRIES).unwrap();
            let started = Instant::now();
            let answer = resolver.resolve(Question::Txt("silent.example."), limit);
            assert_eq!(told(answer.await), "no answer");
            let took = started.elapsed();
            assert!(least <= took && took < long / 3, "{took:?}");
            assert!(count[0].load(Ordering::Relaxed) >= 1);
        });
    }
}

#[test]
fn an_answer_above_answer_bytes() {
    let envelope = inkfold_authcheck::Envelope {
        client: PEER,
        helo: "client.example",
        sender: "a@found.example",
        receiver: "edge.example",
    };
    on_loopback(async {
        let (address, _) = server().await;
        let resolver = HickoryResolver::new(address, TRY_TIME, RETRIES).unwrap();
        let checker = Checker::new(resolver, MonotonicClock::new()).unwrap();
        for (answer_bytes, result) in [
            (11, SpfResult::Fail),
            (10, SpfResult::Stopped(Stop::AnswerSize)),
        ] {
            let limits = Limits {
                answer_bytes,
                ..LIMITS
            };
            let check = checker.check_envelope(envelope, limits).await;
            assert_eq!(check.spf().result, result);
        }
    });
}

/// The listener, the session, the checks and the resolver of the product, from `EHLO` to `250`. Nothing of it is
/// logged but the end of the session (INV-7).
#[test]
fn a_whole_session_over_tcp_with_spf_and_dkim() {
    static EDGE: OnceLock<Edge<HickoryResolver, MonotonicClock>> = OnceLock::new();

    log::install();
    on_loopback(async {
        let (address, count) = server().await;
        let resolver = HickoryResolver::new(address, TRY_TIME, RETRIES).unwrap();
        let checker = Checker::new(resolver, MonotonicClock::new()).unwrap();
        let edge = EDGE.get_or_init(|| Edge::with(checker, World::default()));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let ports = || {
            let recipients = FakeRecipients(edge.world.clone());
            (recipients, edge.layer(), NoTls(PhantomData))
        };
        tokio::spawn(listen(listener, Arc::new(settings()), ports));

        let commands = OPEN.join("\r\n");
        let message = signed();
        let all = format!(
            "{commands}\r\nBDAT {} LAST\r\n{message}QUIT\r\n",
            message.len()
        );
        client.write_all(all.as_bytes()).await.unwrap();
        let mut replies = String::new();
        client.read_to_string(&mut replies).await.unwrap();
        assert!(
            replies.ends_with("250 2.1.0\r\n250 2.1.5\r\n250 2.6.0\r\n221 2.0.0 edge.example\r\n"),
            "{replies}"
        );

        let results = edge.results();
        assert_eq!(results.spf.result, SpfResult::Pass);
        let dkim: Vec<_> = results.dkim.iter().map(|dkim| dkim.result).collect();
        assert_eq!(dkim, [DkimResult::Pass, DkimResult::PermError]);
        assert_eq!(results.dmarc.result, DmarcResult::Pass);
        assert_eq!(results.used.queries, 4);
        assert_eq!(count[0].load(Ordering::Relaxed), 4);
    });
    let output = log::output();
    assert!(!output.contains("football"), "{output}");
}
