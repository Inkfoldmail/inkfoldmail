//! The measurement of OP-22: the peak memory of sessions whose header block is as large as it may be. It checks
//! nothing and is run by hand, one process for each number: `plan/status/T12b1.md` has the command.

#![expect(clippy::unused_async_trait_impl, reason = "the fakes answer at once")]

use std::fmt::Write as _;
use std::sync::OnceLock;

use inkfold_authcheck::MonotonicClock;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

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
    static SETTINGS: OnceLock<Settings> = OnceLock::new();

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
    let settings = SETTINGS.get_or_init(settings);

    let mut builder = tokio::runtime::Builder::new_current_thread();
    let runtime = builder.enable_time().build().unwrap();
    runtime.block_on(async {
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
            tasks.push(tokio::spawn(async move {
                let commands = OPEN.join("\r\n");
                let commands = format!("{commands}\r\nBDAT {} LAST\r\n", block.len());
                client.write_all(commands.as_bytes()).await.unwrap();
                client.write_all(block.as_bytes()).await.unwrap();
                client.write_all(b"QUIT\r\n").await.unwrap();
                let mut replies = String::new();
                client.read_to_string(&mut replies).await.unwrap();
                assert!(replies.contains("250 2.6.0"), "{replies}");
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
    });
    assert!(WAITING.load(Ordering::Relaxed) >= sessions, "all at once");
}
