//! Each test of card T24f2a. The lookups go to `FakeDns`, the mail servers are the fake of the client's tests, and
//! the opener of the socket gives streams in memory: the public-range addresses here are keys of that opener and
//! nothing else. One test calls `attempt`, with its real opener, over a resolver that cannot name an address.

#[path = "../client/tests/fake.rs"]
#[expect(dead_code, reason = "the client's tests use the rest")]
#[expect(
    clippy::duplicate_mod,
    reason = "a child of the client's tests is not visible here"
)]
mod fake;

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::future::pending;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use inkfold_mta::hosts::{Answer, Mx, Txt};
use inkfold_mta::sts::{self, read_policy};
use inkfold_testkit::{
    Answer as Said, FakeDns, Question, Record, Records, Signed, signed_certificate,
};
use proptest::prelude::*;
use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use rustls::sign::{CertifiedKey, SigningKey, SingleCertAndKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, copy_bidirectional, duplex};
use tokio::time::sleep;
use tokio_rustls::TlsAcceptor;

use self::fake::{Act, Fake, Wire, now, say};
use super::*;
use crate::client::{Code, NoTls, Stage};

const DOMAIN: &str = "example.org";
const SENDER: &[u8] = b"a@example.net";
const NAME: &[u8] = b"mail.example.net";
const MESSAGE: [&[u8]; 2] = [b"Subject: Hi\r\n", b"\r\nbody\r\n"];
const OWN_ADDRESS: [IpAddr; 1] = [IpAddr::V4(Ipv4Addr::new(198, 41, 0, 4))];
const OWN: Own<'static> = Own {
    names: &["edge.example.net"],
    addresses: &OWN_ADDRESS,
};
const B: &[u8] = b"b@example.org";
const C: &[u8] = b"c@example.org";
const UTF: &[u8] = "\u{e9}@example.org".as_bytes();
const ONE: &[(u8, &[u8])] = &[(3, B)];
const TWO: &[(u8, &[u8])] = &[(3, B), (5, C)];
const THREE: &[(u8, &[u8])] = &[(3, B), (5, UTF), (7, C)];

use Outcome::{Deferred, Delivered, Failed, Unanswered};

/// Never connected to: a key of the opener.
fn ip(host: u8) -> IpAddr {
    Ipv4Addr::new(198, 41, host, 1).into()
}

fn host(number: u8) -> String {
    format!("mx{number}.example.org")
}

/// The MX record and the address of each host.
fn hosts(preferences: &[u16]) -> Vec<(String, Record)> {
    (1..)
        .zip(preferences)
        .flat_map(|(number, &preference)| {
            let address = Ipv4Addr::new(198, 41, number, 1);
            [
                (DOMAIN.to_owned(), Record::Mx(preference, host(number))),
                (host(number), Record::A(address)),
            ]
        })
        .collect()
}

/// A resolver over [`FakeDns`].
struct Zone {
    dns: FakeDns,
    alias: Vec<String>,
    /// A question for this name never ends.
    hang: Option<String>,
    dropped: AtomicBool,
}

struct Dropped<'a>(&'a AtomicBool);

impl Drop for Dropped<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

impl Zone {
    fn new(records: Vec<(String, Record)>) -> Self {
        Self {
            dns: FakeDns::new(records),
            alias: Vec::new(),
            hang: None,
            dropped: AtomicBool::new(false),
        }
    }

    async fn ask<T>(
        &self,
        name: &str,
        question: Question,
        pick: impl Fn(Records) -> Vec<T>,
    ) -> Answer<T> {
        let name = name.trim_end_matches('.');
        if self.hang.as_deref() == Some(name) {
            let _dropped = Dropped(&self.dropped);
            return pending().await;
        }
        if self.alias.iter().any(|alias| alias == name) {
            return Answer::Alias("elsewhere.example.net".to_owned());
        }
        match self.dns.ask(question, Duration::from_secs(5)) {
            Said::Records(records) => Answer::Records(pick(records)),
            Said::NoSuchName => Answer::NoSuchName,
            Said::NoData => Answer::NoRecords,
            Said::Code(_) | Said::NoAnswer | Said::Hangs => Answer::LookupError,
        }
    }

    fn asked(&self) -> usize {
        self.dns.asked().len()
    }
}

#[expect(clippy::unused_async_trait_impl, reason = "a fake answers at once")]
impl Resolver for Zone {
    async fn mx(&self, name: &str) -> Answer<Mx> {
        let question = Question::Mx(name.into());
        self.ask(name, question, |records| match records {
            Records::Mx(mx) => mx
                .into_iter()
                .map(|(preference, host)| Mx { preference, host })
                .collect(),
            _ => Vec::new(),
        })
        .await
    }

    async fn a(&self, name: &str) -> Answer<Ipv4Addr> {
        let question = Question::A(name.into());
        self.ask(name, question, |records| match records {
            Records::A(a) => a,
            _ => Vec::new(),
        })
        .await
    }

    async fn aaaa(&self, name: &str) -> Answer<Ipv6Addr> {
        let question = Question::Aaaa(name.into());
        self.ask(name, question, |_| Vec::new()).await
    }

    async fn txt(&self, _: &str) -> Answer<Txt> {
        unreachable!("the test settles the state")
    }
}

/// What the opener and the journal saw, in order.
#[derive(Clone, Debug, PartialEq)]
enum Event {
    Open(IpAddr, Duration),
    BeforeDot(Vec<u8>),
    Attempted(Vec<(u8, Outcome)>),
}

type Log = Rc<RefCell<Vec<Event>>>;
type Wires = Rc<RefCell<Vec<Arc<std::sync::Mutex<Wire>>>>>;

/// What the opener does when it is asked for one address.
enum Serve {
    Smtp(Wire),
    /// A server behind a real handshake: its certificate names these hosts.
    Tls(Wire, &'static [&'static str]),
    Refuse,
    Hang,
}

#[derive(Default)]
struct Net {
    log: Log,
    servers: RefCell<HashMap<IpAddr, VecDeque<Serve>>>,
    wires: Wires,
    /// The SNI of each handshake that a server saw.
    names: Rc<RefCell<Vec<String>>>,
    began: Option<Instant>,
}

impl Net {
    fn new(servers: Vec<(u8, Serve)>) -> Self {
        let mut by_address: HashMap<IpAddr, VecDeque<Serve>> = HashMap::new();
        for (number, serve) in servers {
            by_address.entry(ip(number)).or_default().push_back(serve);
        }
        Self {
            servers: RefCell::new(by_address),
            began: Some(Instant::now()),
            ..Self::default()
        }
    }

    async fn open(&self, to: SocketAddr) -> io::Result<Box<dyn Stream>> {
        assert_eq!(to.port(), 25);
        let at = self.began.map_or_default(|began| began.elapsed());
        self.log.borrow_mut().push(Event::Open(to.ip(), at));
        let serve = self
            .servers
            .borrow_mut()
            .get_mut(&to.ip())
            .and_then(VecDeque::pop_front);
        match serve {
            Some(Serve::Smtp(wire)) => {
                let fake = Fake::new(wire);
                self.wires.borrow_mut().push(fake.wire());
                Ok(Box::new(fake))
            }
            Some(Serve::Tls(wire, certified)) => {
                let fake = Fake::new(wire);
                self.wires.borrow_mut().push(fake.wire());
                let (ours, theirs) = duplex(64 * 1024);
                let names = Rc::clone(&self.names);
                tokio::task::spawn_local(serve_tls(theirs, fake, certified, names));
                Ok(Box::new(ours))
            }
            Some(Serve::Hang) => pending().await,
            Some(Serve::Refuse) | None => Err(io::ErrorKind::ConnectionRefused.into()),
        }
    }

    /// The addresses asked for, in order.
    fn opened(&self) -> Vec<IpAddr> {
        let log = self.log.borrow();
        log.iter()
            .filter_map(|event| match event {
                Event::Open(address, _) => Some(*address),
                _ => None,
            })
            .collect()
    }

    /// All that the client said on one connection, in plain text and in TLS.
    fn said(&self, connection: usize) -> [String; 2] {
        let wire = self.wires.borrow()[connection].clone();
        let sent = wire.lock().unwrap().sent.clone();
        sent.map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
    }
}

/// `fake` behind a pipe, with a real handshake where `STARTTLS` is answered.
async fn serve_tls(
    mut theirs: DuplexStream,
    mut fake: Fake,
    certified: &'static [&'static str],
    names: Rc<RefCell<Vec<String>>>,
) {
    let mut buffer = [0; 4096];
    loop {
        let Ok(said) = fake.read(&mut buffer).await else {
            return;
        };
        if theirs.write_all(&buffer[..said]).await.is_err() {
            return;
        }
        if buffer[..said].starts_with(b"220 go") {
            break;
        }
        let Ok(heard @ 1..) = theirs.read(&mut buffer).await else {
            return;
        };
        fake.write_all(&buffer[..heard]).await.unwrap();
        fake.flush().await.unwrap();
    }
    let Ok(mut ours) = acceptor(certified).accept(theirs).await else {
        return;
    };
    names.borrow_mut().push(
        ours.get_ref()
            .1
            .server_name()
            .unwrap_or_default()
            .to_owned(),
    );
    let mut fake = fake.into_tls();
    copy_bidirectional(&mut ours, &mut fake).await.ok();
}

const ROOT: u8 = 1;
const LEAF: u8 = 2;

fn key(seed: u8) -> Arc<dyn SigningKey> {
    // PKCS #8 of an Ed25519 key, up to its 32 bytes.
    let mut der = b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20".to_vec();
    der.extend([seed; 32]);
    let der = PrivatePkcs8KeyDer::from(der);
    default_provider()
        .key_provider
        .load_private_key(der.into())
        .unwrap()
}

fn signed(subject: &str, seed: u8, dns_names: &[&str], ca: bool) -> Vec<u8> {
    let spki = key(seed).public_key().unwrap().to_vec();
    signed_certificate(&Signed {
        subject,
        issuer: "root",
        spki: &spki,
        issuer_seed: &[ROOT; 32],
        validity: ["200101000000Z", "20990101000000Z"],
        dns_names,
        addresses: &[],
        ca,
    })
}

fn acceptor(certified: &[&str]) -> TlsAcceptor {
    let leaf = CertificateDer::from(signed("leaf", LEAF, certified, false));
    let shown = CertifiedKey::new(vec![leaf], key(LEAF));
    let config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(shown)));
    TlsAcceptor::from(Arc::new(config))
}

/// The client of the product, over a file of roots with the one test authority.
fn client() -> tls::Client {
    const LETTERS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut base64 = String::new();
    for chunk in signed("root", ROOT, &[], true).chunks(3) {
        let mut three = [0; 4];
        three[1..=chunk.len()].copy_from_slice(chunk);
        let bits = u32::from_be_bytes(three);
        for i in 0..4 {
            let letter = LETTERS[(bits >> (18 - 6 * i)) as usize & 63];
            base64.push(if i <= chunk.len() { letter.into() } else { '=' });
        }
    }
    let pem = format!("-----BEGIN CERTIFICATE-----\n{base64}\n-----END CERTIFICATE-----\n");
    // One file for each call: the tests run at once.
    let name = format!(
        "inkfold-t24f2a-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    );
    let path = std::env::temp_dir().join(name);
    std::fs::write(&path, pem).unwrap();
    let (roots, unread) = tls::read_roots(&path).unwrap();
    std::fs::remove_file(path).unwrap();
    assert_eq!(unread, 0);
    tls::Client::new(&roots).unwrap()
}

/// A journal that writes down its calls.
#[derive(Default)]
struct Book {
    log: Log,
    stop: bool,
    /// This call of `attempted`, counted from 0, is refused.
    refuse: Option<usize>,
    records: usize,
    /// The server says this just before the dot.
    stray: Option<Wires>,
}

#[expect(clippy::unused_async_trait_impl, reason = "a fake answers at once")]
impl Journal for Book {
    async fn before_dot(&mut self, places: &[u8]) -> Step {
        self.log
            .borrow_mut()
            .push(Event::BeforeDot(places.to_vec()));
        if let Some(wires) = &self.stray {
            now(wires.borrow().last().unwrap(), say("250 early\r\n"));
        }
        if self.stop { Step::Stop } else { Step::Go }
    }

    async fn attempted(&mut self, results: &[(u8, Outcome)]) -> Result<(), Stopped> {
        self.log
            .borrow_mut()
            .push(Event::Attempted(results.to_vec()));
        self.records += 1;
        if self.refuse == Some(self.records - 1) {
            Err(Stopped)
        } else {
            Ok(())
        }
    }
}

/// One attempt to make.
struct Case {
    zone: Zone,
    net: Net,
    book: Book,
    state: Option<State>,
    /// The settling holds its answer for this long.
    held: Duration,
    counted: Counted,
    name: &'static [u8],
    domain: &'static str,
    sender: &'static [u8],
    recipients: &'static [(u8, &'static [u8])],
    message: [&'static [u8]; 2],
}

impl Case {
    fn new(records: Vec<(String, Record)>, servers: Vec<(u8, Serve)>) -> Self {
        let net = Net::new(servers);
        let book = Book {
            log: Rc::clone(&net.log),
            ..Book::default()
        };
        Self {
            zone: Zone::new(records),
            net,
            book,
            state: Some(State::NoEnforce),
            held: Duration::ZERO,
            counted: Counted::default(),
            name: NAME,
            domain: DOMAIN,
            sender: SENDER,
            recipients: ONE,
            message: MESSAGE,
        }
    }

    async fn run(&mut self) -> (Ended, Tally) {
        let client = client();
        let cache = Mutex::new(Cache::default());
        let clock = || Duration::ZERO;
        let outside = Outside {
            resolver: &self.zone,
            own: OWN,
            name: self.name,
            tls: &client,
            cache: &cache,
            now: &clock,
        };
        let mailing = Mailing {
            domain: self.domain,
            sender: self.sender,
            recipients: self.recipients,
            message: self.message,
            needs_smtputf8: false,
        };
        let (state, held, counted) = (self.state.take(), self.held, self.counted);
        let settle = async move || {
            sleep(held).await;
            match state {
                Some(state) => (state, counted),
                None => pending().await,
            }
        };
        let net = &self.net;
        let mut drawn = 0;
        let random = move || {
            drawn += 1;
            drawn
        };
        let open = |to| net.open(to);
        let local = tokio::task::LocalSet::new();
        local
            .run_until(attempt_by(
                &outside,
                &mailing,
                &mut self.book,
                random,
                open,
                settle,
            ))
            .await
    }

    /// The results that the journal got, call by call.
    fn records(&self) -> Vec<Vec<(u8, Outcome)>> {
        let log = self.net.log.borrow();
        log.iter()
            .filter_map(|event| match event {
                Event::Attempted(results) => Some(results.clone()),
                _ => None,
            })
            .collect()
    }

    /// The outcome of each place, over all calls of the journal.
    fn outcomes(&self) -> Vec<(u8, Outcome)> {
        let mut all = self.records().concat();
        all.sort_by_key(|&(place, _)| place);
        all
    }
}

/// A server that answers one stage its own way.
fn server(stage: &str, reply: &str) -> Wire {
    script(&[(stage, vec![say(reply)])])
}

fn script(acts: &[(&str, Vec<Act>)]) -> Wire {
    let script = acts.iter().cloned();
    Wire {
        script: script.map(|(stage, acts)| (stage.into(), acts)).collect(),
        ..Wire::default()
    }
}

fn good() -> Serve {
    Serve::Smtp(Wire::default())
}

fn smtp(stage: &str, reply: &str) -> Serve {
    Serve::Smtp(server(stage, reply))
}

/// A server that offers `STARTTLS`.
fn starttls(mut wire: Wire, certified: &'static [&'static str]) -> Serve {
    wire.offers[0] = vec!["STARTTLS"];
    Serve::Tls(wire, certified)
}

const NAMES: &[&str] = &["mx1.example.org", "mx2.example.org"];
const OTHER: &[&str] = &["mx9.example.org"];

fn enforce(allowed: &[u8]) -> State {
    let allowed: Vec<String> = allowed.iter().map(|&number| host(number)).collect();
    let text = format!(
        "version: STSv1\r\nmode: enforce\r\nmx: {}\r\nmax_age: 604800\r\n",
        allowed.join("\r\nmx: ")
    );
    let policy = read_policy(text.as_bytes(), &mut sts::Budget::new(65_536)).unwrap();
    State::Enforce(Arc::new(policy))
}

/// A server that takes the connect and says nothing.
fn silent() -> Serve {
    Serve::Smtp(script(&[("greeting", Vec::new())]))
}

const fn seconds(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}

#[tokio::test(start_paused = true)]
async fn no_connection_on_port_25_before_the_state_is_settled() {
    let mut case = Case::new(hosts(&[10]), vec![(1, good())]);
    case.held = seconds(100);
    case.state = Some(State::NoEnforce);
    let log = Rc::clone(&case.net.log);
    let watch = async {
        sleep(seconds(99)).await;
        assert_eq!(*log.borrow(), []);
    };
    let (ran, ()) = tokio::join!(case.run(), watch);
    assert_eq!(ran.0, Ended::Done);
    assert_eq!(case.net.log.borrow()[0], Event::Open(ip(1), seconds(100)));
}

#[tokio::test(start_paused = true)]
async fn the_policy_reaches_the_walk_under_enforce_alone() {
    for (state, first) in [
        (enforce(&[2]), 2),
        (State::NoEnforce, 1),
        (State::NotFetched, 1),
    ] {
        let mut case = Case::new(hosts(&[10, 20]), vec![(1, good()), (2, good())]);
        case.state = Some(state);
        case.run().await;
        assert_eq!(case.net.opened()[0], ip(first));
        let asked = case.zone.dns.asked();
        let for_first = asked
            .iter()
            .any(|(question, _)| *question == Question::A(host(1)));
        assert_eq!(for_first, first == 1);
    }
}

#[test]
fn every_requirement_has_its_tls() {
    use TlsRequirement::{Dane, DaneAndPkix, Opportunistic, Pkix, Unauthenticated};
    for (requirement, tls) in [
        (Pkix, Tls::Required),
        (Dane, Tls::Required),
        (DaneAndPkix, Tls::Required),
        (Unauthenticated, Tls::Required),
        (Opportunistic, Tls::IfOffered),
    ] {
        assert_eq!(tls_of(requirement), tls, "{requirement:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn the_three_states_at_a_host() {
    for server in [good(), starttls(Wire::default(), OTHER)] {
        let mut case = Case::new(hosts(&[10]), vec![(1, server)]);
        case.state = Some(enforce(&[1]));
        case.run().await;
        assert_eq!(case.outcomes(), [(3, Deferred(None))]);
        assert!(!case.net.said(0).concat().contains("MAIL"));
    }
    for state in [|| State::NoEnforce, || State::NotFetched] {
        let mut case = Case::new(hosts(&[10]), vec![(1, good())]);
        case.state = Some(state());
        case.run().await;
        assert_eq!(case.outcomes(), [(3, Delivered(250))]);
        assert!(case.net.said(0)[0].contains("MAIL"));

        let mut case = Case::new(hosts(&[10]), vec![(1, starttls(Wire::default(), OTHER))]);
        case.state = Some(state());
        case.run().await;
        assert_eq!(case.outcomes(), [(3, Delivered(250))]);
        let [plain, tls] = case.net.said(0);
        assert!(!plain.contains("MAIL") && tls.contains("MAIL"));
    }
}

#[tokio::test(start_paused = true)]
async fn the_name_of_the_host_is_the_name_of_the_handshake() {
    let first = starttls(server("mail", "451 later\r\n"), NAMES);
    let mut case = Case::new(
        hosts(&[10, 20]),
        vec![(1, first), (2, starttls(Wire::default(), NAMES))],
    );
    case.run().await;
    assert_eq!(case.outcomes(), [(3, Delivered(250))]);
    assert_eq!(*case.net.names.borrow(), [host(1), host(2)]);
}

/// A better host that is passed over in one of five ways, and a worse one that refuses for good.
#[tokio::test(start_paused = true)]
async fn a_skipped_better_host_keeps_a_worse_hosts_5yz_from_a_bounce() {
    #[derive(Clone, Copy, Debug)]
    enum Skip {
        Alias,
        LookupError,
        NotAllowed,
        NoPublicAddress,
        NotConnected,
    }
    use Skip::{Alias, LookupError, NoPublicAddress, NotAllowed, NotConnected};
    for stage in ["rcpt0", "mail"] {
        for skip in [
            Alias,
            LookupError,
            NotAllowed,
            NoPublicAddress,
            NotConnected,
        ] {
            // With no better host, and with the skipped host behind the one that refuses: a bounce.
            for (preferences, outcome) in [
                (Some((10, 20)), Deferred(None)),
                (None, Failed(Some(550))),
                (Some((20, 10)), Failed(Some(550))),
            ] {
                let (better, worse) = preferences.unwrap_or((0, 20));
                let mut records = vec![
                    (DOMAIN.to_owned(), Record::Mx(worse, host(2))),
                    (host(2), Record::A(Ipv4Addr::new(198, 41, 2, 1))),
                ];
                let mut servers = vec![];
                if preferences.is_some() {
                    records.push((DOMAIN.to_owned(), Record::Mx(better, host(1))));
                    let address = match skip {
                        NoPublicAddress => Ipv4Addr::new(10, 0, 0, 1),
                        _ => Ipv4Addr::new(198, 41, 1, 1),
                    };
                    let record = match skip {
                        LookupError => Record::Code(2),
                        _ => Record::A(address),
                    };
                    records.push((host(1), record));
                    servers.push((1, Serve::Refuse));
                }
                let refusing = server(stage, "550 no\r\n");
                let state = if let NotAllowed = skip {
                    servers.push((2, starttls(refusing, NAMES)));
                    enforce(&[2])
                } else {
                    servers.push((2, Serve::Smtp(refusing)));
                    State::NoEnforce
                };
                let mut case = Case::new(records, servers);
                if matches!(skip, Alias) && preferences.is_some() {
                    case.zone.alias.push(host(1));
                }
                case.state = Some(state);
                case.run().await;
                assert_eq!(
                    case.outcomes(),
                    [(3, outcome)],
                    "{stage} {skip:?} {preferences:?}"
                );
            }
        }
    }
}

/// A 451 at the greeting of preference 10, an alias of preference 10, a 550 at `RCPT` of preference 20.
#[tokio::test(start_paused = true)]
async fn a_code_that_a_host_gave_goes_before_the_entry() {
    let mut case = Case::new(
        hosts(&[10, 10, 20]),
        vec![
            (1, smtp("greeting", "451 later\r\n")),
            (3, smtp("rcpt0", "550 no\r\n")),
        ],
    );
    case.zone.alias.push(host(2));
    case.run().await;
    assert_eq!(case.outcomes(), [(3, Deferred(Some(451)))]);
}

#[tokio::test(start_paused = true)]
async fn the_preference_of_each_host_reaches_after_hosts() {
    for (preferences, outcome) in [
        ([10, 20], Deferred(Some(451))),
        ([20, 10], Failed(Some(550))),
    ] {
        let mut case = Case::new(
            hosts(&preferences),
            vec![
                (1, smtp("greeting", "451 later\r\n")),
                (2, smtp("mail", "550 no\r\n")),
            ],
        );
        case.run().await;
        assert_eq!(case.outcomes(), [(3, outcome)], "{preferences:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_failed_connect_is_an_entry_and_is_counted() {
    for (first, failed, timed_out) in [(Serve::Refuse, 1, 0), (Serve::Hang, 0, 1)] {
        let mut case = Case::new(
            hosts(&[10, 20]),
            vec![(1, first), (2, smtp("mail", "550 no\r\n"))],
        );
        let (_, tally) = case.run().await;
        assert_eq!(case.outcomes(), [(3, Deferred(None))]);
        let counted = (tally.connect_failed, tally.connect_timed_out);
        assert_eq!(counted, (failed, timed_out));
    }
    // The entry of the host that was not reached stands before that of the one behind it, at the same preference.
    let mut case = Case::new(
        hosts(&[10, 10]),
        vec![(1, Serve::Refuse), (2, smtp("greeting", "451 later\r\n"))],
    );
    case.run().await;
    assert_eq!(case.outcomes(), [(3, Deferred(None))]);
    // The walk gives no address that `mail` refuses, so the third count has no way through `attempt`.
    let mut tally = Tally::default();
    tally.count(NoConnection::NotPublic);
    assert_eq!(
        tally,
        Tally {
            not_public: 1,
            ..Tally::default()
        }
    );
}

#[tokio::test(start_paused = true)]
async fn open_places_go_on_and_the_others_do_not() {
    let first = smtp("rcpt1", "451 later\r\n");
    let mut case = Case::new(hosts(&[10, 20]), vec![(1, first), (2, good())]);
    case.recipients = TWO;
    case.run().await;
    assert_eq!(
        *case.net.log.borrow(),
        [
            Event::Open(ip(1), Duration::ZERO),
            Event::BeforeDot(vec![3]),
            Event::Attempted(vec![(3, Delivered(250))]),
            Event::Open(ip(2), Duration::ZERO),
            Event::BeforeDot(vec![5]),
            Event::Attempted(vec![(5, Delivered(250))]),
        ]
    );
    let second = case.net.said(1)[0].clone();
    assert!(second.contains("RCPT TO:<c@") && !second.contains("RCPT TO:<b@"));
}

#[tokio::test(start_paused = true)]
async fn a_place_named_before_the_dot_gets_no_further_host() {
    let first = smtp("dot", "451 later\r\n");
    let mut case = Case::new(hosts(&[10, 20]), vec![(1, first), (2, good())]);
    case.run().await;
    assert_eq!(case.net.opened(), [ip(1)]);
    assert_eq!(case.outcomes(), [(3, Deferred(Some(451)))]);
}

#[tokio::test(start_paused = true)]
async fn after_go_the_next_journal_call_has_every_named_place() {
    let cases = [
        (vec![say("250 ok\r\n")], false, Delivered(250)),
        (vec![say("550 no\r\n")], false, Failed(Some(550))),
        (vec![say("451 later\r\n")], false, Deferred(Some(451))),
        (vec![Act::Close], false, Unanswered),
        (vec![say("250 ok\r\n")], true, Deferred(None)),
    ];
    for (reply, stray, outcome) in cases {
        let wire = script(&[("dot", reply)]);
        let mut case = Case::new(hosts(&[10, 20]), vec![(1, Serve::Smtp(wire)), (2, good())]);
        case.recipients = TWO;
        case.book.stray = stray.then(|| Rc::clone(&case.net.wires));
        let (_, tally) = case.run().await;
        // No answer, and an answer before it was asked for, are faults of the dialogue.
        assert_eq!(
            tally.faults,
            usize::from(stray || outcome == Unanswered),
            "{outcome:?}"
        );
        assert_eq!(
            case.net.log.borrow()[1..],
            [
                Event::BeforeDot(vec![3, 5]),
                Event::Attempted(vec![(3, outcome), (5, outcome)]),
            ],
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_stop_before_the_dot_ends_the_attempt_and_records_nothing_of_it() {
    // The place of the second recipient has a result of its own, and it is not recorded either.
    let first = smtp("rcpt1", "550 no\r\n");
    let mut case = Case::new(hosts(&[10, 20]), vec![(1, first), (2, good())]);
    case.recipients = TWO;
    case.book.stop = true;
    assert_eq!(case.run().await.0, Ended::Stopped);
    assert_eq!(case.records(), [[(0, Unanswered); 0]; 0]);
    assert_eq!(case.net.opened(), [ip(1)]);
    let said = case.net.said(0)[0].clone();
    assert!(
        !said.contains("\r\n.\r\n") && !said.contains("QUIT"),
        "{said}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_journal_that_refuses_a_result_ends_the_attempt() {
    let first = smtp("rcpt1", "451 later\r\n");
    let mut case = Case::new(hosts(&[10, 20]), vec![(1, first), (2, good())]);
    case.recipients = TWO;
    case.book.refuse = Some(0);
    assert_eq!(case.run().await.0, Ended::Stopped);
    assert_eq!(case.net.opened(), [ip(1)]);
}

#[tokio::test(start_paused = true)]
async fn lacks_for_some_places_is_a_second_call_at_the_same_address_and_one_attempt() {
    let mut utf8 = Wire::default();
    utf8.offers[0] = vec!["SMTPUTF8", "8BITMIME"];
    let mut case = Case::new(
        hosts(&[10, 20]),
        vec![(1, good()), (1, good()), (2, Serve::Smtp(utf8))],
    );
    case.recipients = THREE;
    let (ended, tally) = case.run().await;
    assert_eq!(ended, Ended::Done);
    assert_eq!(case.net.opened(), [ip(1), ip(1), ip(2)]);
    assert_eq!(
        case.records(),
        [
            vec![(3, Delivered(250)), (7, Delivered(250))],
            vec![(5, Delivered(250))],
        ]
    );
    assert_eq!((tally.second_calls, tally.faults), (1, 0));

    // No connection for the second call: both go on to the next host.
    let mut utf8 = Wire::default();
    utf8.offers[0] = vec!["SMTPUTF8", "8BITMIME"];
    let mut case = Case::new(hosts(&[10, 20]), vec![(1, good()), (2, Serve::Smtp(utf8))]);
    case.recipients = THREE;
    let (_, tally) = case.run().await;
    assert_eq!(case.net.opened(), [ip(1), ip(1), ip(2)]);
    assert_eq!(tally.connect_failed, 1);
    assert_eq!(
        case.records(),
        [vec![
            (3, Delivered(250)),
            (5, Delivered(250)),
            (7, Delivered(250))
        ]]
    );
}

#[tokio::test(start_paused = true)]
async fn what_is_unfit_is_found_before_any_lookup() {
    const BAD: &[(u8, &[u8])] = &[(3, b"b<c@example.org")];
    const NO_END: [&[u8]; 2] = [b"Subject: Hi\r\n", b"no end"];
    const SPACE: &[u8] = b"mail .example.net";
    let failed = vec![(3, Failed(None))];
    for (sender, recipients, name, message, ended, outcomes) in [
        (SENDER, BAD, NAME, MESSAGE, Ended::Done, failed.clone()),
        (
            &b"a\x01@example.net"[..],
            ONE,
            NAME,
            MESSAGE,
            Ended::Done,
            failed.clone(),
        ),
        (SENDER, ONE, NAME, NO_END, Ended::Done, failed),
        (SENDER, ONE, SPACE, MESSAGE, Ended::Install, Vec::new()),
    ] {
        let mut case = Case::new(hosts(&[10]), vec![(1, good())]);
        (case.sender, case.recipients) = (sender, recipients);
        (case.name, case.message) = (name, message);
        assert_eq!(case.run().await.0, ended);
        assert_eq!(case.outcomes(), outcomes);
        assert_eq!(case.net.opened(), [IpAddr::V4(Ipv4Addr::LOCALHOST); 0]);
        assert_eq!(case.zone.asked(), 0);
    }

    // One unfit place beside a fit one: it is recorded before the first connect, and the other goes on.
    let mut case = Case::new(hosts(&[10]), vec![(1, good())]);
    case.recipients = &[(3, b"b<c@example.org"), (5, C)];
    assert_eq!(case.run().await.0, Ended::Done);
    assert_eq!(case.records()[0], [(3, Failed(None))]);
    assert_eq!(case.outcomes(), [(3, Failed(None)), (5, Delivered(250))]);

    // Nothing to send, or a domain that is not ASCII.
    for (recipients, domain) in [(&[][..], DOMAIN), (ONE, "\u{e9}.example")] {
        let mut case = Case::new(hosts(&[10]), vec![]);
        case.recipients = recipients;
        case.domain = domain;
        assert_eq!(case.run().await.0, Ended::Caller);
        assert_eq!(case.records().len() + case.zone.asked(), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn three_minutes_before_the_first_connect() {
    for (hang, held_for_ever, held) in [
        (Some(DOMAIN.to_owned()), false, 0),
        (None, true, 0),
        (Some(host(1)), false, 0),
        // One bound for all of it: what the settling took is gone for the lookups.
        (Some(host(1)), false, 100),
    ] {
        let mut case = Case::new(hosts(&[10]), vec![(1, good())]);
        case.held = seconds(held);
        case.zone.hang = hang.clone();
        if held_for_ever {
            case.state = None;
        }
        let log = Rc::clone(&case.net.log);
        let began = Instant::now();
        let watch = async {
            sleep(Duration::from_millis(179_999)).await;
            assert_eq!(*log.borrow(), [], "{hang:?}");
        };
        // The outer bound is the test's own: without one of ours a lookup that never answers would not end.
        let (ran, ()) = tokio::join!(tokio::time::timeout(seconds(1_000), case.run()), watch);
        let (ended, tally) = ran.unwrap();
        assert_eq!(began.elapsed(), seconds(180), "{hang:?}");
        assert_eq!(ended, Ended::Done);
        assert!(tally.lookups_out_of_time);
        assert_eq!(case.records(), [[(3, Deferred(None))]]);
        assert_eq!(case.zone.dropped.load(Ordering::SeqCst), hang.is_some());
    }
}

#[tokio::test(start_paused = true)]
async fn the_three_minutes_end_at_the_first_connect() {
    let wire = script(&[("greeting", vec![Act::Wait(seconds(230)), say("220 hi\r\n")])]);
    let mut case = Case::new(hosts(&[10]), vec![(1, Serve::Smtp(wire))]);
    case.held = seconds(170);
    assert_eq!(case.run().await.0, Ended::Done);
    assert_eq!(case.outcomes(), [(3, Delivered(250))]);
}

#[tokio::test(start_paused = true)]
async fn no_connect_after_ten_minutes() {
    let servers = (1..=5).map(|number| (number, silent())).collect();
    let mut case = Case::new(hosts(&[10, 20, 30, 40, 50]), servers);
    case.held = seconds(100);
    let began = Instant::now();
    let (ended, tally) = case.run().await;
    assert_eq!(ended, Ended::Done);
    assert!(tally.hosts_out_of_time);
    let log = case.net.log.borrow().clone();
    let opens: Vec<Duration> = log
        .iter()
        .filter_map(|event| match event {
            Event::Open(_, at) => Some(*at),
            _ => None,
        })
        .collect();
    // From the first `connecting`, at 100 s, and not from the start of the attempt.
    assert_eq!(opens, [seconds(100), seconds(400)]);
    // The second greeting has the 300 s that are left, so the attempt ends at 700 s.
    assert_eq!(began.elapsed(), seconds(700));
    assert_eq!(case.outcomes(), [(3, Deferred(None))]);
}

/// A lookup after the first connect has the end of the 10 minutes, and that end is not the one of the 3 minutes.
#[tokio::test(start_paused = true)]
async fn a_lookup_after_the_first_connect_ends_at_ten_minutes() {
    let first = smtp("greeting", "451 later\r\n");
    let mut case = Case::new(hosts(&[10, 20]), vec![(1, first)]);
    case.zone.hang = Some(host(2));
    let began = Instant::now();
    let ran = tokio::time::timeout(seconds(1_000), case.run()).await;
    let (ended, tally) = ran.unwrap();
    assert_eq!(ended, Ended::Done);
    assert_eq!(began.elapsed(), seconds(600));
    assert_eq!(
        (tally.hosts_out_of_time, tally.lookups_out_of_time),
        (true, false)
    );
    assert_eq!(case.outcomes(), [(3, Deferred(Some(451)))]);
}

#[tokio::test(start_paused = true)]
async fn the_waits_of_the_opening_are_cut_to_what_is_left() {
    let cut = cut(seconds(30));
    assert_eq!(
        [cut.greeting, cut.ehlo, cut.starttls, cut.handshake],
        [seconds(30); 4]
    );
    assert_eq!(
        [cut.mail, cut.rcpt, cut.data, cut.block, cut.quit],
        [
            LIMITS.mail,
            LIMITS.rcpt,
            LIMITS.data,
            LIMITS.block,
            LIMITS.quit
        ]
    );
    // Two hosts that close after 285 s: 30 s are left for the third, which is silent.
    let closes = || {
        let acts = vec![Act::Wait(seconds(285)), Act::Close];
        Serve::Smtp(script(&[("greeting", acts)]))
    };
    let mut case = Case::new(
        hosts(&[10, 20, 30]),
        vec![(1, closes()), (2, closes()), (3, silent())],
    );
    let began = Instant::now();
    case.run().await;
    assert_eq!(began.elapsed(), seconds(600));
    assert_eq!(case.net.opened().len(), 3);
}

/// The first call ends behind the 10 minutes: no second connection, also for the places that were to be asked again.
#[tokio::test(start_paused = true)]
async fn no_second_call_after_ten_minutes() {
    let closes = || {
        let acts = vec![Act::Wait(seconds(285)), Act::Close];
        Serve::Smtp(script(&[("greeting", acts)]))
    };
    // The answer to `EHLO` comes at 590 s, and the one to `QUIT` at 610 s.
    let slow = script(&[
        ("ehlo", vec![Act::Wait(seconds(20)), say("250 hi\r\n")]),
        ("quit", vec![Act::Wait(seconds(20)), say("221 bye\r\n")]),
    ]);
    let mut case = Case::new(
        hosts(&[10, 20, 30]),
        vec![(1, closes()), (2, closes()), (3, Serve::Smtp(slow))],
    );
    case.recipients = THREE;
    let began = Instant::now();
    let (_, tally) = case.run().await;
    assert_eq!(began.elapsed(), seconds(610));
    assert_eq!(case.net.opened(), [ip(1), ip(2), ip(3)]);
    assert_eq!(tally.second_calls, 0);
    assert_eq!(
        case.outcomes(),
        [
            (3, Deferred(None)),
            (5, Deferred(None)),
            (7, Deferred(None))
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn no_wait_stands_around_the_dialogue() {
    let wire = script(&[
        ("greeting", vec![Act::Wait(seconds(290)), say("220 hi\r\n")]),
        ("dot", vec![Act::Wait(seconds(590)), say("250 ok\r\n")]),
    ]);
    let mut case = Case::new(hosts(&[10]), vec![(1, Serve::Smtp(wire))]);
    let began = Instant::now();
    case.run().await;
    assert_eq!(began.elapsed(), seconds(880));
    assert_eq!(case.outcomes(), [(3, Delivered(250))]);
}

#[test]
fn the_waits_are_those_of_scr_109() {
    let Limits {
        greeting,
        ehlo,
        starttls,
        handshake,
        mail,
        rcpt,
        data,
        block,
        quit,
        block_bytes,
        reply_bytes,
        reply_lines,
    } = LIMITS;
    let waits = [
        greeting, ehlo, starttls, handshake, mail, rcpt, data, block, quit,
    ];
    let wanted = [300, 300, 120, 60, 300, 300, 120, 180, 30].map(seconds);
    assert_eq!(waits, wanted);
    assert_eq!(
        (block_bytes.get(), reply_bytes, reply_lines),
        (65_536, 65_536, 100)
    );
    assert_eq!(BEFORE_THE_FIRST_CONNECT, seconds(180));
    assert_eq!(FINDING_A_HOST, seconds(600));
}

#[tokio::test(start_paused = true)]
async fn each_end_of_the_walk() {
    let mx = |preference, host: &str| (DOMAIN.to_owned(), Record::Mx(preference, host.to_owned()));
    let bounced = [(3, Failed(None))];
    let delayed = [(3, Deferred(None))];
    let cases = [
        // `AddressLiteral`
        ("[192.0.2.1]", vec![], bounced),
        // `NoSuchDomain`
        (DOMAIN, vec![], bounced),
        // `NullMx`
        (DOMAIN, vec![mx(0, ".")], bounced),
        // `OwnHost`
        (DOMAIN, vec![mx(10, "edge.example.net")], bounced),
        // `NoAddresses`
        (
            DOMAIN,
            vec![mx(10, &host(1)), (host(1), Record::Empty)],
            bounced,
        ),
        // `MxLookupFailed`
        (DOMAIN, vec![(DOMAIN.to_owned(), Record::Code(2))], delayed),
        // `NoneLeft`
        (
            DOMAIN,
            vec![mx(10, &host(1)), (host(1), Record::Code(2))],
            delayed,
        ),
    ];
    for (domain, records, outcomes) in cases {
        let mut case = Case::new(records.clone(), vec![]);
        case.domain = domain;
        assert_eq!(case.run().await.0, Ended::Done);
        assert_eq!(case.outcomes(), outcomes, "{domain} {records:?}");
    }
    // A place with an entry keeps it at an end that bounces.
    let entry = [(20, HostFailure::Temporary(Some(451)))];
    for reason in [NoHost::OwnHost, NoHost::NoAddresses] {
        let outcome = at_the_end(reason, &entry, Some(10));
        assert_eq!(outcome, Deferred(None), "{reason:?}");
        assert_eq!(at_the_end(reason, &[], Some(10)), Failed(None));
    }
}

#[tokio::test(start_paused = true)]
async fn a_failed_handshake_is_followed_by_the_next_host_and_no_second_connection() {
    let mut case = Case::new(
        hosts(&[10, 20]),
        vec![
            (1, starttls(Wire::default(), OTHER)),
            (2, starttls(Wire::default(), NAMES)),
        ],
    );
    case.state = Some(enforce(&[1, 2]));
    case.run().await;
    assert_eq!(case.net.opened(), [ip(1), ip(2)]);
    assert_eq!(case.outcomes(), [(3, Delivered(250))]);
}

#[tokio::test(start_paused = true)]
async fn the_tally_counts_and_names_nothing() {
    let mut records = hosts(&[10, 20, 30, 40]);
    records.push((
        DOMAIN.to_owned(),
        Record::Mx(5, "private.example.org".to_owned()),
    ));
    records.push((
        "private.example.org".to_owned(),
        Record::A(Ipv4Addr::new(10, 0, 0, 1)),
    ));
    let mut case = Case::new(
        records,
        vec![(2, Serve::Smtp(script(&[("mail", vec![Act::Fail])])))],
    );
    case.zone.alias.extend([host(1), host(4)]);
    case.counted = Counted {
        not_fetched: true,
        refresh_failed: true,
        enforce_pushed_out: 7,
    };
    let (ended, tally) = case.run().await;
    assert_eq!(
        tally,
        Tally {
            policy: case.counted,
            aliases: 2,
            without_public_address: 1,
            connect_failed: 1,
            faults: 1,
            ..Tally::default()
        }
    );
    // A stream that holds the canary, made with an opener that makes no socket.
    let open = |_| std::future::ready(Ok::<_, io::Error>("mx1.example.org 198.41.1.1"));
    let stream = connect::mail_by(ip(1), &[], &State::NoEnforce, open)
        .await
        .unwrap();
    assert_eq!(format!("{stream:?}"), "MailStream(..)");
    let text = format!("{tally:?}{ended:?}{stream:?}");
    for canary in ["example", "198.41", "10.0.0"] {
        assert!(!text.contains(canary), "{text}");
    }
}

fn places(count: u8) -> Vec<Place<'static>> {
    (0..count)
        .map(|at| Place {
            at: at.into(),
            number: at,
            address: B,
            tried: Vec::new(),
        })
        .collect()
}

/// Every `Sent` of the table of `verdict`, with and without a line before the dot.
#[test]
fn the_results_of_one_call() {
    use HostFailure::{Permanent, Temporary};
    let code = |number| Code {
        number,
        enhanced: None,
    };
    let stages = [
        Stage::Greeting,
        Stage::Ehlo,
        Stage::StartTls,
        Stage::Mail,
        Stage::Rcpt,
        Stage::Data,
        Stage::Body,
        Stage::FinalDot,
    ];
    let mut all = vec![
        Sent::Delivered(code(250)),
        Sent::Unanswered,
        Sent::NoTls(NoTls::NotOffered),
        Sent::NoTls(NoTls::Handshake),
        Sent::NoTls(NoTls::Refused(code(454))),
        Sent::Lacks(Extension::EightBitMime, Cause::Message),
    ];
    for stage in stages {
        all.push(Sent::Refused(stage, code(550)));
        all.push(Sent::Later(stage, Some(code(451))));
        all.push(Sent::Later(stage, None));
    }
    for sent in all {
        for named in [&[][..], &[0]] {
            let judged = results_of(&[sent], named, false, 20, Some(10), places(1));
            let (final_, open) = (judged.finals.len(), judged.open.len());
            assert_eq!(final_ + open + judged.again.len(), 1, "{sent:?}");
            if !named.is_empty() {
                assert_eq!(final_, 1, "a named place without a result: {sent:?}");
            }
        }
    }
    // It cannot occur, and gets its result all the same.
    let sent = [Sent::Refused(Stage::Mail, code(550))];
    let judged = results_of(&sent, &[0], false, 10, Some(10), places(1));
    assert_eq!(judged.finals, [(0, Failed(Some(550)))]);
    let again = [
        Sent::Later(Stage::Mail, None),
        Sent::Lacks(Extension::SmtpUtf8, Cause::ThisRecipient),
    ];
    let judged = results_of(&again, &[0], false, 10, Some(10), places(2));
    assert_eq!(judged.finals, [(0, Deferred(None))]);
    // The same answer without a line before the dot is an entry of the host.
    let judged = results_of(&sent, &[], false, 10, Some(10), places(1));
    assert_eq!(judged.open[0].tried, [(10, Permanent(Some(550)))]);
    // A worse host's 5yz at `RCPT` behind a better host that was skipped.
    let sent = [Sent::Refused(Stage::Rcpt, code(550))];
    let judged = results_of(&sent, &[], false, 20, Some(10), places(1));
    assert_eq!(judged.finals, [(0, Deferred(None))]);
    // The second call, and one more `Again`: no third.
    let sent = [
        Sent::Later(Stage::Mail, None),
        Sent::Lacks(Extension::SmtpUtf8, Cause::ThisRecipient),
    ];
    let first = results_of(&sent, &[], false, 10, Some(10), places(2));
    assert_eq!((first.again.len(), first.open.len()), (1, 1));
    let second = results_of(&sent, &[], true, 10, Some(10), places(2));
    assert_eq!((second.again.len(), second.open.len()), (0, 2));
    assert_eq!(second.open[0].tried, [(10, Temporary(None))]);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// Any script of hosts and answers: every place is recorded once, a line before the dot gets its results next,
    /// and nothing is opened once the journal stopped.
    #[test]
    fn every_place_is_recorded_once(
        script_of_hosts in prop::collection::vec(0_u8..8, 1..10),
        count in 1_usize..=3,
        stop in any::<bool>(),
        refuse in prop::option::of(0_usize..3),
    ) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        runtime.block_on(async {
            let preferences: Vec<u16> = (1..=4).map(|number| number * 10).collect();
            let servers = script_of_hosts.iter().zip((1..=4).cycle()).map(|(&kind, number)| {
                let serve = match kind {
                    0 => Serve::Refuse,
                    1 => smtp("greeting", "451 later\r\n"),
                    2 => smtp("rcpt0", "550 no\r\n"),
                    3 => smtp("rcpt1", "451 later\r\n"),
                    4 => smtp("mail", "550 no\r\n"),
                    5 => smtp("dot", "451 later\r\n"),
                    _ => good(),
                };
                (number, serve)
            });
            let mut case = Case::new(hosts(&preferences), servers.collect());
            case.recipients = &THREE[..count];
            case.book.stop = stop;
            case.book.refuse = refuse;
            let (ended, _) = case.run().await;

            let mut recorded: Vec<u8> = case.outcomes().iter().map(|&(place, _)| place).collect();
            let all: Vec<u8> = case.recipients.iter().map(|&(place, _)| place).collect();
            if ended == Ended::Done {
                assert_eq!(recorded, all);
            } else {
                assert_eq!(ended, Ended::Stopped);
                let before = recorded.len();
                recorded.dedup();
                assert_eq!(recorded.len(), before);
            }
            let log = case.net.log.borrow();
            let mut waiting: Vec<u8> = Vec::new();
            for event in log.iter() {
                match event {
                    Event::BeforeDot(places) => {
                        assert_eq!(waiting, [0; 0]);
                        if !case.book.stop {
                            waiting = places.clone();
                        }
                    }
                    Event::Attempted(results) => {
                        for place in &waiting {
                            assert!(results.iter().any(|(named, _)| named == place));
                        }
                        waiting.clear();
                    }
                    Event::Open(..) => assert_eq!(waiting, [0; 0]),
                }
            }
            if ended == Ended::Stopped {
                assert!(!matches!(log.last(), Some(Event::Open(..))));
            }
        });
    }
}

/// A resolver that has no record and no address of any kind, whatever is asked: only a TXT `id`, so that the product
/// fetches.
struct Nowhere;

#[expect(clippy::unused_async_trait_impl, reason = "a fake answers at once")]
impl Resolver for Nowhere {
    async fn mx(&self, _: &str) -> Answer<Mx> {
        Answer::NoSuchName
    }

    async fn a(&self, _: &str) -> Answer<Ipv4Addr> {
        Answer::NoSuchName
    }

    async fn aaaa(&self, _: &str) -> Answer<Ipv6Addr> {
        Answer::NoSuchName
    }

    async fn txt(&self, _: &str) -> Answer<Txt> {
        Answer::Records(vec![vec![b"v=STSv1; id=1;".to_vec()]])
    }
}

// The one test with the product's opener: nothing it is given can name an address.
#[tokio::test]
async fn attempt_settles_with_the_product_and_bounces_a_domain_that_is_not_there() {
    let client = client();
    let cache = Mutex::new(Cache::default());
    let clock = || Duration::ZERO;
    let outside = Outside {
        resolver: &Nowhere,
        own: Own {
            names: &[],
            addresses: &[],
        },
        name: NAME,
        tls: &client,
        cache: &cache,
        now: &clock,
    };
    let mailing = Mailing {
        domain: DOMAIN,
        sender: SENDER,
        recipients: ONE,
        message: MESSAGE,
        needs_smtputf8: false,
    };
    let mut book = Book::default();
    let (ended, tally) = attempt(&outside, &mailing, &mut book, || 0).await;
    assert_eq!(ended, Ended::Done);
    assert!(
        tally.policy.not_fetched,
        "the product's settling did not fetch"
    );
    assert_eq!(
        *book.log.borrow(),
        [Event::Attempted(vec![(3, Failed(None))])]
    );
}
