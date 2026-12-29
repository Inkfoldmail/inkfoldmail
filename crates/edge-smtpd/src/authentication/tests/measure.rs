//! The measurement of OP-22: the peak memory of sessions whose header block is as large as it may be. It checks
//! nothing and is run by hand, one process for each number: `plan/status/T12b1.md` has the command.

#![expect(clippy::unused_async_trait_impl, reason = "the fakes answer at once")]

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::OnceLock;

use inkfold_authcheck::{HickoryResolver, MonotonicClock};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

use super::dns::server_that;
use super::*;
use crate::session::Settings;

/// Keeps nothing, so that only the session and its checks are measured.
struct Nowhere;

impl Store for Nowhere {
    type Message = Self;

    async fn begin(&mut self, _: Envelope) -> Self {
        Self
    }
}

impl Stored for Nowhere {
    async fn piece(&mut self, _: &[u8]) {}

    async fn end(self, authentication: Authentication) -> Outcome {
        let Authentication::Checked(results) = authentication else {
            panic!("not checked");
        };
        println!("{:?} {:?}", results.dmarc.result, results.used);
        Outcome::Stored
    }
}

static WAITING: AtomicUsize = AtomicUsize::new(0);

/// Holds the first question after `DATA` until every session has come to its own.
struct Gate {
    sessions: usize,
}

impl Resolver for Gate {
    async fn resolve(&self, question: Question<'_>, _: Duration) -> Answer {
        if matches!(question, Question::Txt(name) if name.contains("._domainkey.") || name.starts_with("_dmarc."))
        {
            WAITING.fetch_add(1, Ordering::Relaxed);
            while WAITING.load(Ordering::Relaxed) < self.sessions {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
        Answer::NoSuchName
    }
}

/// Bytes of the names in one signature. With 1,000 no key was asked for.
const LIST: usize = 500;

/// `text` again and again, up to `room` bytes.
fn fill(text: &str, room: usize) -> String {
    text.repeat(room / text.len())
}

/// Of a message without a body (RFC 6376, 3.4.3), so that the key is asked for.
const NO_BODY: &str = "frcCV1k9oG9oKj3dpUqdJg1PxRT2RSN/XKdLCPjaYaY=";

/// A header block of about `size` bytes, its `From` field as large as `from`. Each shape comes to a question
/// after `DATA`: for a key, or for a policy, which takes a single author.
fn block(shape: &str, size: usize, from: usize) -> String {
    let one = format!("From: {}<a@b.example>\r\n", fill("a ", from - 24));
    let many = format!("From: {}a@b.example\r\n", fill("a@b,", from - 20));
    let signature = |name: &str| {
        let names = fill(":a", LIST);
        format!("{name}a=rsa-sha256; d=x.example; s=s; bh={NO_BODY}; b=YQ==; h=from{names}\r\n")
    };
    let room = size - from - 2;
    let (from, mut fields) = match shape {
        "one-field" => {
            let text = fill("aaaaaa\r\n ", room - 20);
            (one, format!("X: {}\r\n", text.trim_end()))
        }
        // As many as the library reads.
        "dkim" => (many, signature("DKIM-Signature: v=1; ").repeat(16)),
        "arc" => {
            let mut fields = String::new();
            for set in 1..=50 {
                let chain = if set == 1 { "none" } else { "pass" };
                fields += &signature(&format!("ARC-Message-Signature: i={set}; "));
                write!(
                    fields,
                    "ARC-Seal: i={set}; a=rsa-sha256; cv={chain}; d=x.example; s=s; b=YQ==\r\n\
                     ARC-Authentication-Results: i={set}; x.example; none\r\n"
                )
                .unwrap();
            }
            (many, fields)
        }
        // Any other shape is a field that is said again and again, such as `a:`.
        field => (one, fill(&format!("{field}\r\n"), room)),
    };
    // What is left goes to the costliest filling that was found.
    fields += &fill("a:\r\n", room - fields.len());
    let block = format!("{from}{fields}\r\n");
    assert!(block.len() <= size, "{} > {size}", block.len());
    block
}

#[test]
#[ignore = "a measurement, run by hand"]
fn memory() {
    static BLOCK: OnceLock<String> = OnceLock::new();
    static CHECKER: OnceLock<Checker<Gate, MonotonicClock>> = OnceLock::new();

    let number = |name: &str, default: usize| {
        std::env::var(name).map_or(default, |value| value.parse().unwrap())
    };
    let sessions = number("SESSIONS", 25);
    let shape = std::env::var("SHAPE").unwrap_or_else(|_| "one-field".into());
    let limits = Limits {
        header_bytes: number("HEADER_BYTES", LIMITS.header_bytes),
        from_bytes: number("FROM_BYTES", LIMITS.from_bytes),
        ..LIMITS
    };
    let block = BLOCK.get_or_init(|| block(&shape, limits.header_bytes, limits.from_bytes));
    let checker =
        CHECKER.get_or_init(|| Checker::new(Gate { sessions }, MonotonicClock::new()).unwrap());

    let mut builder = tokio::runtime::Builder::new_current_thread();
    let runtime = builder.enable_time().build().unwrap();
    runtime.block_on(at_once(sessions, checker, limits, OPEN[1], block));
    assert!(WAITING.load(Ordering::Relaxed) >= sessions, "all at once");
}

/// Runs this many sessions side by side, each with one message.
async fn at_once<R: Resolver + 'static>(
    sessions: usize,
    checker: &'static Checker<R, MonotonicClock>,
    limits: Limits,
    sender: &str,
    message: &'static str,
) {
    static SETTINGS: OnceLock<Settings> = OnceLock::new();
    let settings = SETTINGS.get_or_init(settings);
    let commands = [OPEN[0], sender, OPEN[2]].join("\r\n");
    let commands = format!("{commands}\r\nBDAT {} LAST\r\n", message.len());
    let mut tasks = Vec::new();
    for session in 0..sessions {
        let (mut client, server) = duplex(4096);
        let network = u8::try_from(session / 5).unwrap();
        let name = "edge.example".into();
        let mut layer = Authenticating::new(Nowhere, checker, name, limits, || 1_800_000_000);
        tasks.push(tokio::spawn(async move {
            serve(
                settings,
                Ipv4Addr::new(10, 0, network, 1).into(),
                server,
                &mut FakeRecipients(World::default()),
                &mut layer,
                &mut NoTls(PhantomData),
            )
            .await;
        }));
        let commands = commands.clone();
        tasks.push(tokio::spawn(async move {
            client.write_all(commands.as_bytes()).await.unwrap();
            client.write_all(message.as_bytes()).await.unwrap();
            client.write_all(b"QUIT\r\n").await.unwrap();
            let mut replies = String::new();
            client.read_to_string(&mut replies).await.unwrap();
            assert!(replies.contains("250 2.6.0"), "{replies}");
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
}

/// Bytes of TXT data in each answer of the server below.
static ANSWER: AtomicUsize = AtomicUsize::new(0);
/// The most that was tried. An answer is one DNS message of at most 65,535 bytes, its other parts included.
const LARGEST: usize = 65_000;
const SENDER: &str = "a.b.c.d.e.f.sender.example";

/// The record that lets the checks of `most_queries.eml` go on, so that they ask as much as they can.
fn record(name: &str) -> String {
    let says = |say: Say| match say {
        Say::Txt(text) => text,
        _ => String::new(),
    };
    let label = name.split('.').next().unwrap();
    match name {
        SENDER => {
            let includes = (0..10).map(|n| format!(" include:i{n}.example"));
            format!("v=spf1{} ip4:10.0.0.0/8 -all", includes.collect::<String>())
        }
        "_dmarc.example" => "v=DMARC1; p=reject; sp=reject; np=none".into(),
        _ if name.ends_with("._domainkey.arc.example") => says(key("test.")),
        _ if name.contains("._domainkey.") => says(key("brisbane.")),
        // `_dmarc.d0.example` and the like: the walk goes on to the top.
        _ if label == "_dmarc" && name.split('.').count() == 3 && !name.contains("author") => {
            "v=DMARC1; p=none; psd=n".into()
        }
        _ if label == "_dmarc" => String::new(),
        _ => "v=spf1 -all".into(),
    }
}

/// Every TXT answer has as much data as is wanted: the record, and one of no meaning beside it.
fn large_answers(query: &[u8], tcp: bool) -> Vec<u8> {
    encoded(query, tcp, |name| {
        let record = record(name);
        let rest = "x".repeat(ANSWER.load(Ordering::Relaxed).saturating_sub(record.len()));
        let mut texts = vec![record, rest];
        texts.retain(|text| !text.is_empty());
        Some(texts)
    })
}

/// The answer with the TXT records of the name asked for; `None` is "no such name", and so is every other type. What
/// does not fit into 512 bytes comes over TCP (RFC 1035, 4.2.1).
fn encoded(query: &[u8], tcp: bool, texts: impl Fn(&str) -> Option<Vec<String>>) -> Vec<u8> {
    let mut labels = Vec::new();
    let mut at = 12;
    while query[at] > 0 {
        let end = at + 1 + usize::from(query[at]);
        labels.push(str::from_utf8(&query[at + 1..end]).unwrap());
        at = end;
    }
    let question = &query[12..at + 5];
    let head = |flags: u16, records: u16| {
        let mut head = query[..2].to_vec();
        for number in [flags, 1, records, 0, 0] {
            head.extend(number.to_be_bytes());
        }
        [&head, question].concat()
    };
    let texts = (question[question.len() - 3] == 16)
        .then(|| texts(&labels.join(".")))
        .flatten();
    let Some(texts) = texts else {
        return head(0x8183, 0);
    };
    let mut answer = head(0x8180, texts.len().try_into().unwrap());
    for text in texts {
        let data: Vec<u8> = text
            .as_bytes()
            .chunks(255)
            .flat_map(|piece| [&[u8::try_from(piece.len()).unwrap()], piece].concat())
            .collect();
        answer.extend(b"\xc0\x0c\0\x10\0\x01\0\0\0\x3c");
        answer.extend(u16::try_from(data.len()).unwrap().to_be_bytes());
        answer.extend(data);
    }
    if tcp || answer.len() <= 512 {
        answer
    } else {
        head(0x8380, 0)
    }
}

/// The resolver of the product. It holds the answer to the last question of a message until every session has come
/// to it: by then each has all its answers.
struct Last {
    resolver: HickoryResolver,
    sessions: usize,
}

/// As [`Last`], but it holds the answer to this one question, and others may follow.
struct HeldAt {
    resolver: HickoryResolver,
    sessions: usize,
    name: String,
}

impl Resolver for HeldAt {
    async fn resolve(&self, question: Question<'_>, limit: Duration) -> Answer {
        let held = matches!(question, Question::Txt(name) if name == self.name);
        let answer = self.resolver.resolve(question, limit).await;
        if held {
            WAITING.fetch_add(1, Ordering::Relaxed);
            while WAITING.load(Ordering::Relaxed) < self.sessions {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
        answer
    }
}

impl Resolver for Last {
    async fn resolve(&self, question: Question<'_>, limit: Duration) -> Answer {
        let last = matches!(question, Question::Txt("_dmarc.d0.example."));
        // With one session this shows that nothing is asked after it.
        let over = self.sessions == 1 && WAITING.load(Ordering::Relaxed) > 0;
        assert!(!over, "not the last");
        let answer = self.resolver.resolve(question, limit).await;
        if last {
            WAITING.fetch_add(1, Ordering::Relaxed);
            while WAITING.load(Ordering::Relaxed) < self.sessions {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
        answer
    }
}

/// `most_queries.eml` was made by the measurement `most_queries` of `inkfold-authcheck` and signed with the
/// published keys of RFC 8463: 16 DKIM signatures and 50 ARC sets, all good. The header block is filled up to its
/// limit.
#[test]
#[ignore = "a measurement, run by hand"]
fn answers() {
    static MESSAGE: OnceLock<String> = OnceLock::new();
    static CHECKER: OnceLock<Checker<Last, MonotonicClock>> = OnceLock::new();

    let number = |name: &str, default: usize| {
        std::env::var(name).map_or(default, |value| value.parse().unwrap())
    };
    let sessions = number("SESSIONS", 25);
    let limits = Limits {
        answer_bytes: number("ANSWER_BYTES", LIMITS.answer_bytes),
        ..LIMITS
    };
    let answer = number("ANSWER", limits.answer_bytes).min(LARGEST);
    ANSWER.store(answer, Ordering::Relaxed);
    let message = MESSAGE.get_or_init(|| {
        let message = include_str!("most_queries.eml").replace('\n', "\r\n");
        let block = message.find("\r\n\r\n").unwrap() + 4;
        fill("a:\r\n", limits.header_bytes - block) + &message
    });

    let mut builder = tokio::runtime::Builder::new_current_thread();
    let runtime = builder.enable_all().build().unwrap();
    runtime.block_on(async {
        let (address, count) = server_that(large_answers).await;
        let checker = CHECKER.get_or_init(|| {
            let resolver = HickoryResolver::new(address, TRY_TIME, RETRIES).unwrap();
            Checker::new(Last { resolver, sessions }, MonotonicClock::new()).unwrap()
        });
        let sender = format!("MAIL FROM:<a@{SENDER}>");
        at_once(sessions, checker, limits, &sender, message).await;
        println!("queries over UDP and TCP: {count:?}");
    });
    assert_eq!(WAITING.load(Ordering::Relaxed), sessions, "all at once");
}

/// The TXT records of the names in [`filled`]. A name that is not here does not exist.
static ZONE: OnceLock<HashMap<String, Vec<String>>> = OnceLock::new();

fn from_the_zone(query: &[u8], tcp: bool) -> Vec<u8> {
    encoded(query, tcp, |name| ZONE.get().unwrap().get(name).cloned())
}

/// Eleven SPF records, each of which includes the next and is filled with ` a`, two bytes for a term that takes 64
/// when it is read. None of these terms is evaluated. The `exp=` of the first is asked for after all eleven were read,
/// and it is no lookup that RFC 7208 counts.
fn chain(record_bytes: usize) -> HashMap<String, Vec<String>> {
    let records = (0..11).map(|n| {
        let own = match n {
            0 => "v=spf1 include:i1.example -all exp=why.example".into(),
            10 => "v=spf1 -all".into(),
            n => format!("v=spf1 include:i{}.example -all", n + 1),
        };
        let terms = fill(" a", record_bytes - own.len());
        (format!("i{n}.example"), vec![own + &terms])
    });
    records.collect()
}

/// Answers that are built to take as much memory as the limits allow.
#[test]
#[ignore = "a measurement, run by hand"]
fn filled() {
    static MESSAGE: &str = "From: a@b.example\r\n\r\n";
    static CHECKER: OnceLock<Checker<HeldAt, MonotonicClock>> = OnceLock::new();

    let sessions = std::env::var("SESSIONS").map_or(25, |value| value.parse().unwrap());
    ZONE.set(chain(LIMITS.answer_bytes)).unwrap();

    let mut builder = tokio::runtime::Builder::new_current_thread();
    let runtime = builder.enable_all().build().unwrap();
    runtime.block_on(async {
        let (address, count) = server_that(from_the_zone).await;
        let checker = CHECKER.get_or_init(|| {
            let resolver = HickoryResolver::new(address, TRY_TIME, RETRIES).unwrap();
            let name = "why.example.".into();
            let resolver = HeldAt {
                resolver,
                sessions,
                name,
            };
            Checker::new(resolver, MonotonicClock::new()).unwrap()
        });
        at_once(
            sessions,
            checker,
            LIMITS,
            "MAIL FROM:<a@i0.example>",
            MESSAGE,
        )
        .await;
        println!("queries over UDP and TCP: {count:?}");
    });
    assert_eq!(WAITING.load(Ordering::Relaxed), sessions, "all at once");
}
