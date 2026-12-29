//! The checks between a session and a fake store. DNS is a table in memory here, and a server on loopback in
//! `dns`.
#![expect(clippy::unused_async_trait_impl, reason = "the fakes answer at once")]

mod checks;
mod dns;
mod limits;
mod measure;
mod runtime;

use std::marker::PhantomData;
use std::net::Ipv4Addr;
use std::sync::Mutex;
use std::sync::atomic::AtomicU64;

use inkfold_authcheck::{
    Answer, Arc as Chain, DkimResult, DmarcResult, Policy, Question, Records, SpfResult, Stop,
};

use super::*;
use crate::session::serve;
use crate::session::tests::fakes::{
    FakeMessage, FakeMessages, FakeRecipients, Flight, NoTls, PEER, Script, Seen, World, body,
    flight, lines, paused, settings,
};

const OPEN: [&str; 3] = [
    "EHLO client.example",
    "MAIL FROM:<a@football.example.com>",
    "RCPT TO:<b@example.com>",
];

/// What the table says to a question.
#[derive(Clone)]
enum Say {
    Txt(String),
    A(Ipv4Addr),
    /// SERVFAIL.
    Broken,
}

/// Names and what they have, a record of the questions, and a clock that only questions move.
#[derive(Default)]
struct FakeDns {
    zone: Vec<(&'static str, Say)>,
    asked: Mutex<Vec<String>>,
    /// The time that the caller gave for each question.
    times: Mutex<Vec<Duration>>,
    /// How far each question moves the clock, in milliseconds.
    step: u64,
    clock: AtomicU64,
    /// The question, counted from 0, that never gets an answer.
    hangs_at: Option<usize>,
    /// How long an answer takes on tokio's clock.
    late: Duration,
    /// How many replies the client had at each question.
    replies: Mutex<Vec<usize>>,
    world: World,
}

impl FakeDns {
    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }

    fn set(&mut self, name: &str, say: Say) {
        let known = self.zone.iter_mut().find(|(known, _)| *known == name);
        known.unwrap().1 = say;
    }
}

impl Resolver for &FakeDns {
    async fn resolve(&self, question: Question<'_>, limit: Duration) -> Answer {
        let (kind, name) = match question {
            Question::Txt(name) => ("TXT", name),
            Question::A(name) => ("A", name),
            Question::Mx(name) => ("MX", name),
            Question::Aaaa(name) => ("AAAA", name),
            Question::Ptr(_) => ("PTR", ""),
        };
        let name = name.trim_end_matches('.');
        let number = {
            let mut asked = self.asked.lock().unwrap();
            asked.push(format!("{kind} {name}"));
            asked.len() - 1
        };
        self.times.lock().unwrap().push(limit);
        self.replies
            .lock()
            .unwrap()
            .push(self.world.replies().len());
        self.clock.fetch_add(self.step, Ordering::Relaxed);
        if self.hangs_at == Some(number) {
            std::future::pending::<()>().await;
        }
        if !self.late.is_zero() {
            tokio::time::sleep(self.late).await;
        }
        match self.zone.iter().find(|(known, _)| *known == name) {
            None => Answer::NoSuchName,
            Some((_, Say::Broken)) => Answer::Temporary,
            Some((_, Say::Txt(text))) if kind == "TXT" => {
                Answer::Records(Records::Txt(vec![text.clone().into_bytes()]))
            }
            Some((_, Say::A(address))) if kind == "A" => {
                Answer::Records(Records::A(vec![*address]))
            }
            Some(_) => Answer::NoData,
        }
    }
}

impl Clock for &FakeDns {
    fn now(&self) -> Duration {
        Duration::from_millis(self.clock.load(Ordering::Relaxed))
    }
}

/// What the store was told of each message that ended.
type Told = Arc<Mutex<Vec<Authentication>>>;

struct FakeStore(FakeMessages, Told);
struct FakeStored(FakeMessage, Told);

impl Store for FakeStore {
    type Message = FakeStored;

    async fn begin(&mut self, envelope: Envelope) -> FakeStored {
        FakeStored(self.0.begin(envelope).await, Arc::clone(&self.1))
    }
}

impl Stored for FakeStored {
    async fn piece(&mut self, bytes: &[u8]) {
        self.0.piece(bytes).await;
    }

    async fn end(self, authentication: Authentication) -> Outcome {
        self.1.lock().unwrap().push(authentication);
        self.0.end().await
    }
}

/// An edge with the checks in it.
struct Edge<R: 'static, C: 'static> {
    checker: &'static Checker<R, C>,
    limits: Limits,
    now: fn() -> u64,
    world: World,
    told: Told,
}

impl Edge<&'static FakeDns, &'static FakeDns> {
    /// The table is given back too, for its questions.
    fn new(dns: FakeDns) -> (Self, &'static FakeDns) {
        let world = dns.world.clone();
        let dns: &'static FakeDns = Box::leak(Box::new(dns));
        (Self::with(Checker::new(dns, dns).unwrap(), world), dns)
    }
}

impl<R: Resolver, C: Clock> Edge<R, C> {
    fn with(checker: Checker<R, C>, world: World) -> Self {
        Self {
            checker: Box::leak(Box::new(checker)),
            limits: LIMITS,
            now: || 1_800_000_000,
            world,
            told: Told::default(),
        }
    }

    fn layer(&self) -> Authenticating<FakeStore, R, C> {
        let messages = FakeMessages {
            world: self.world.clone(),
            outcome: Outcome::Stored,
            delay: Duration::ZERO,
        };
        let store = FakeStore(messages, Arc::clone(&self.told));
        let name = "edge.example".into();
        Authenticating::new(store, self.checker, name, self.limits, self.now)
    }

    async fn serve(&self, script: Script) {
        let mut recipients = FakeRecipients(self.world.clone());
        let mut no_tls = NoTls(PhantomData);
        let mut layer = self.layer();
        serve(
            &settings(),
            PEER,
            script,
            &mut recipients,
            &mut layer,
            &mut no_tls,
        )
        .await;
    }

    /// A whole session. Gives the replies after the greeting.
    fn run(&self, flights: Vec<Flight>) -> Vec<String> {
        paused(self.serve(Script::new(&self.world, flights)));
        self.world.replies().split_off(1)
    }

    fn told(&self) -> Vec<Authentication> {
        self.told.lock().unwrap().clone()
    }

    /// The results of the only message.
    fn results(&self) -> Results {
        let told = self.told();
        let [Authentication::Checked(results)] = &*told else {
            panic!("not one checked message: {told:?}");
        };
        Results::clone(results)
    }
}

/// `message` by `DATA`, after `commands`.
fn send(commands: &[&str], message: &str) -> Vec<Flight> {
    let mut flights = lines(commands);
    flights.push(flight(1, "DATA\r\n"));
    flights.push(body(format!("{message}.\r\n")));
    flights
}

const ACCEPTED: [&str; 4] = [
    "250 2.1.0",
    "250 2.1.5",
    "354 Start mail input",
    "250 2.6.0",
];

/// The lines of RFC 8463 between these two headings.
fn rfc_8463(from: &str, to: &str) -> Vec<&'static str> {
    let text = include_str!("../../../../vectors/third-party/authcheck/rfc8463.txt");
    let (_, rest) = text.rsplit_once(from).unwrap();
    rest.split_once(to).unwrap().0.lines().collect()
}

/// The signed message of RFC 8463, A.3: two signatures of football.example.com.
fn signed() -> String {
    let lines = rfc_8463("A.3.  Signed Message", "Author's Address");
    let start = lines.iter().position(|line| line.contains("a=ed25519"));
    let message = lines[start.unwrap()..].join("\r\n");
    let message = message.replace("\r\n   ", "\r\n");
    format!("{}\r\n", message.trim())
}

/// The key records of RFC 8463, A.2.
fn key(name: &str) -> Say {
    let text = rfc_8463("A.2.  Public Key DNS Records", "A.3.  Signed Message").concat();
    let (_, record) = text.split_once(name).unwrap();
    let (record, _) = record.split_once(')').unwrap();
    Say::Txt(record.split('"').skip(1).step_by(2).collect())
}

/// All that [`signed`] needs to pass from [`PEER`]: five questions, two of them for SPF.
fn football() -> FakeDns {
    let txt = |text: &str| Say::Txt(text.into());
    FakeDns {
        zone: vec![
            (
                "football.example.com",
                txt("v=spf1 a:mail.football.example.com -all"),
            ),
            ("mail.football.example.com", Say::A([192, 0, 2, 1].into())),
            ("brisbane._domainkey.football.example.com", key("brisbane.")),
            ("test._domainkey.football.example.com", key("test.")),
            // `psd=n` ends the walk up the tree here.
            (
                "_dmarc.football.example.com",
                txt("v=DMARC1; p=reject; psd=n"),
            ),
        ],
        ..FakeDns::default()
    }
}

const SPF: [&str; 2] = ["TXT football.example.com", "A mail.football.example.com"];
