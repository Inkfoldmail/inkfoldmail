//! Tests 3 and 4: the real work, confined. The program is the edge alone. The client, the DNS and the spool are in the
//! test, which is not confined.

#![expect(clippy::unused_async_trait_impl, reason = "the store answers at once")]

use std::io::{Read, Write};
use std::marker::PhantomData;
use std::net::{IpAddr, Ipv4Addr, Shutdown, TcpListener, TcpStream, UdpSocket};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::Child;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use inkfold_authcheck::{Checker, HickoryResolver, MonotonicClock};
use inkfold_evp::{EdgeSig, Record, Uuid};
use inkfold_signed::directory::{Contents, Row, write};
use inkfold_signed::ed25519::SigningKey;
use tokio::io::{AsyncRead, AsyncReadExt, Repeat, Take, repeat};
use zeroize::Zeroizing;

use super::attempts::both;
use super::starts::line_of;
use super::*;
use crate::admission::Admission;
use crate::authentication::{
    Authenticating, Authentication, LIMITS, RETRIES, Store, Stored, TRY_TIME,
};
use crate::check::{CheckSlot, Held, Seams, judge};
use crate::envelope::Envelope;
use crate::handover::{Deadlines, HandedOver, Part, Sealed, Spool, hand_over};
use crate::listener::listen;
use crate::port;
use crate::ports::Outcome;
use crate::routes::{Folder, Routes};
use crate::session::Settings;
use crate::session::tests::fakes::{FakeRecipients, NoTls, World};
use crate::tls::Tls;
use crate::tls::tests::{Daemon as Keyd, Does, client_config, runtime, setup};

const DNS_PORT: &str = "T28C_DNS_PORT";
const SPOOL_UID: &str = "T28C_SPOOL_UID";
/// The program answers `STARTTLS` with [`Tls`].
const WITH_TLS: &str = "T12C2A_TLS";
/// The program keeps each message and gives it to the check's thread (card T12c4c).
const JUDGES: &str = "T12C4C_JUDGE";
/// With [`WITH_TLS`], small limits for the signature and the handshake (card T12c5b1, deliverable 6).
const SMALL_LIMITS: &str = "T12C5B1_SMALL";
/// The program opens the routes folder and looks at its file once, confined (card T12c3a).
const WITH_ROUTES: &str = "T12C3A_ROUTES";
const MINUTE: Duration = Duration::from_mins(1);

// The program's side.

fn read_routes(path: &Path, owner: u32, group: u32) {
    let folder = Folder { path, owner, group };
    let public = SigningKey::from_seed(&[0x0b; 32]).public_half();
    let routes = Routes::open(folder, public, [0; 16], "a@example.com", SystemTime::now).unwrap();
    routes.look().unwrap();
    println!("routes read");
}

/// A Directory that is good now, where `edge-spool` puts it.
fn write_routes(root: &Path) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let contents = Contents {
        version: now,
        expires_at: now + 60,
        domains: &["example.com"],
        rows: &[Row {
            hmac_addr: [1; 32],
            account: [2; 16],
        }],
        dir_key: &[0x0d; 32],
        install_id: &[0; 16],
    };
    let directory = write(&contents, &SigningKey::from_seed(&[0x0b; 32])).unwrap();
    let routes = root.join(ROUTES);
    fs::write(routes.join("directory"), &directory[..]).unwrap();
    for (path, mode) in [(routes.join("directory"), 0o644), (routes, 0o710)] {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }
}

/// In the order of SCR-074: the port, the sandbox, the log. Then what cards T12c5b and later do: the port listens, and
/// each message is checked with the DNS and handed over to the spool.
pub fn daemon(root: &Path) {
    static CHECKER: OnceLock<Checker<HickoryResolver, MonotonicClock>> = OnceLock::new();

    let socket = port::bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    let dns: u16 = env::var(DNS_PORT).unwrap().parse().unwrap();
    let store = ToSpool {
        path: root.join(SPOOL).join("socket"),
        uid: env::var(SPOOL_UID).unwrap().parse().unwrap(),
        judges: env::var_os(JUDGES).map(|_| CheckSlot::new()),
    };
    // Before the sandbox, as the chain's file is read (card T12c2b). The key daemon runs as the spool's user here.
    let tls = env::var_os(WITH_TLS).map(|_| {
        let mut tls = setup(root.join(KEYD).join("socket"), store.uid);
        if env::var_os(SMALL_LIMITS).is_some() {
            tls.signer_limit = Duration::from_secs(1);
            tls.handshake_limit = Duration::from_secs(3);
        }
        Arc::new(tls)
    });
    // Before the sandbox: the program itself never asks for this, so the call is not on the list.
    println!("\nport {}", socket.local_addr().unwrap().port());
    let routes = root.join(ROUTES);
    let found = env::var_os(WITH_ROUTES).map(|_| fs::metadata(&routes).unwrap());
    let abi = confine(root, dns);
    if let Some(found) = found {
        read_routes(&routes, found.uid(), found.gid());
    }
    inkfold_obs::log_to_stderr("edge-smtpd").unwrap();
    if let Some(abi) = abi {
        abi.log();
    }

    let mut builder = tokio::runtime::Builder::new_current_thread();
    let runtime = builder.enable_all().build().unwrap();
    runtime.block_on(async {
        let listener = socket.listen(128).unwrap();
        let dns = (Ipv4Addr::LOCALHOST, dns).into();
        let resolver = HickoryResolver::new(dns, TRY_TIME, RETRIES).unwrap();
        let checker =
            CHECKER.get_or_init(|| Checker::new(resolver, MonotonicClock::new()).unwrap());
        let settings = Settings {
            name: "edge.example".into(),
            admission: Admission::new(5),
        };
        let behind = move || {
            let name = "edge.example".into();
            let now = || 1_800_000_000;
            let messages = Authenticating::new(store.clone(), checker, name, LIMITS, now);
            (FakeRecipients(World::default()), messages)
        };
        let settings = Arc::new(settings);
        if let Some(tls) = tls {
            let ports = move || {
                let (recipients, messages) = behind();
                (recipients, messages, Tls::new(Arc::clone(&tls)))
            };
            listen(listener, settings, ports).await;
        }
        let ports = move || {
            let (recipients, messages) = behind();
            (recipients, messages, NoTls(PhantomData))
        };
        listen(listener, settings, ports).await
    });
}

/// Hands each message over as one opaque record of its length.
#[derive(Clone)]
struct ToSpool {
    path: PathBuf,
    uid: u32,
    judges: Option<CheckSlot>,
}

struct Arriving {
    store: ToSpool,
    /// Before card T12c3 there is no key for it.
    to_postmaster: bool,
    length: u32,
    /// With [`JUDGES`], the message.
    kept: Vec<u8>,
}

impl Store for ToSpool {
    type Message = Arriving;

    async fn begin(&mut self, envelope: Envelope, _: IpAddr) -> Arriving {
        Arriving {
            store: self.clone(),
            to_postmaster: envelope.recipients == [b"Postmaster"],
            length: 0,
            kept: Vec::new(),
        }
    }
}

impl Stored for Arriving {
    async fn piece(&mut self, bytes: &[u8]) -> Option<Outcome> {
        self.length += u32::try_from(bytes.len()).unwrap();
        if self.store.judges.is_some() {
            self.kept.extend_from_slice(bytes);
        }
        None
    }

    async fn end(self, authentication: Authentication, _: tokio::time::Instant) -> Outcome {
        if let Some(slot) = &self.store.judges {
            let held = Held {
                message: Zeroizing::new(self.kept),
                permit: slot.take().await.unwrap(),
            };
            let (probe, spawn) = (Seams::REAL.probe, Seams::REAL.spawn);
            let checked = judge(held, authentication.clone(), |_| 0, probe, spawn).await;
            println!("judged: {checked:?}");
        }
        if let Authentication::Checked(results) = authentication {
            let dkim: Vec<_> = results.dkim.iter().map(|one| one.result).collect();
            let (spf, dmarc) = (results.spf.result, results.dmarc.result);
            println!("checked: spf {spf:?}, dkim {dkim:?}, dmarc {dmarc:?}");
        }
        if self.to_postmaster {
            return Outcome::NoKey;
        }
        let spool = Spool {
            path: &self.store.path,
            uid: self.store.uid,
        };
        let deadlines = Deadlines {
            answer: MINUTE,
            room: MINUTE,
            commit_by: None,
        };
        let part = |len: u32| repeat(b'a').take(len.into());
        let record = Opaque {
            length: self.length,
            parts: [part(3), part(4), part(self.length), part(2)],
        };
        let handed_over = hand_over(spool, 1, [record], deadlines).await;
        println!("{} bytes: {handed_over:?}", self.length);
        match handed_over {
            HandedOver::Stored => Outcome::Stored,
            _ => Outcome::NoRoom,
        }
    }
}

struct Opaque {
    length: u32,
    parts: [Take<Repeat>; 4],
}

impl Sealed for Opaque {
    fn record(&self) -> Record<'_> {
        Record {
            delivery_id: [1; 16],
            account: Uuid([2; 16]),
            routing: b"routing",
            seal_epoch: 7,
            pkesk_len: 3,
            envelope_len: 4,
            seipd_len: self.length,
            previews_len: 2,
        }
    }

    fn part(&mut self, part: Part) -> &mut (dyn AsyncRead + Send + Unpin) {
        &mut self.parts[match part {
            Part::Pkesk => 0,
            Part::Envelope => 1,
            Part::Seipd => 2,
            Part::Previews => 3,
        }]
    }

    async fn edge_sig(self) -> Option<EdgeSig> {
        Some(EdgeSig {
            edge_sig: [[0x55; 32]; 2],
        })
    }
}

// The test's side.

/// The DNS on a port of its own. How many questions came over UDP and over TCP.
type Asked = Arc<[AtomicUsize; 2]>;

/// The name in a question, and what its TXT record says. Every other name does not exist.
const ZONE: [(&[u8], &str); 3] = [
    (
        b"\x08football\x07example\x03com\0",
        "v=spf1 ip4:127.0.0.1 -all",
    ),
    (
        b"\x08brisbane\x0a_domainkey\x08football\x07example\x03com\0",
        "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=",
    ),
    (
        b"\x06_dmarc\x08football\x07example\x03com\0",
        "v=DMARC1; p=reject; psd=n",
    ),
];

/// After RFC 1035, section 4. The first name of [`ZONE`] is cut short over UDP, so the resolver asks again over TCP.
fn answer(query: &[u8], tcp: bool) -> Vec<u8> {
    let name = query[12..].iter().position(|byte| *byte == 0).unwrap() + 1;
    // With the type and the class.
    let question = &query[12..12 + name + 4];
    let found = ZONE
        .iter()
        .position(|(known, _)| *known == &question[..name]);
    let (flags, answers): ([u8; 2], u8) = match found {
        None => ([0x81, 0x83], 0),
        Some(0) if !tcp => ([0x83, 0x80], 0),
        Some(_) => ([0x81, 0x80], 1),
    };
    let mut all = [
        &query[..2],
        &flags,
        &[0, 1, 0, answers, 0, 0, 0, 0],
        question,
    ]
    .concat();
    if answers == 1 {
        let text = ZONE[found.unwrap()].1.as_bytes();
        let length = u8::try_from(text.len()).unwrap();
        // The name of the question, TXT, the class 1, 60 seconds.
        all.extend(b"\xc0\x0c\0\x10\0\x01\0\0\0\x3c\0");
        all.extend([length + 1, length]);
        all.extend(text);
    }
    all
}

/// It ends with the test program.
fn serve_dns(udp: UdpSocket, tcp: Option<TcpListener>) -> Asked {
    let asked = Asked::default();
    let count = Arc::clone(&asked);
    thread::spawn(move || {
        let mut query = [0; 512];
        loop {
            let (length, peer) = udp.recv_from(&mut query).unwrap();
            count[0].fetch_add(1, Ordering::Relaxed);
            udp.send_to(&answer(&query[..length], false), peer).unwrap();
        }
    });
    let count = Arc::clone(&asked);
    if let Some(tcp) = tcp {
        thread::spawn(move || {
            for stream in tcp.incoming() {
                let mut stream = stream.unwrap();
                let mut length = [0; 2];
                while stream.read_exact(&mut length).is_ok() {
                    let mut query = vec![0; u16::from_be_bytes(length).into()];
                    stream.read_exact(&mut query).unwrap();
                    count[1].fetch_add(1, Ordering::Relaxed);
                    let answer = answer(&query, true);
                    let length = u16::try_from(answer.len()).unwrap().to_be_bytes();
                    stream.write_all(&[&length, &*answer].concat()).unwrap();
                }
            }
        });
    }
    asked
}

/// `Commit` and `Stored`, by hand (SCR-051).
const COMMIT: [u8; 5] = [0, 0, 0, 1, 0x24];
const STORED: [u8; 5] = [0, 0, 0, 1, 0xa1];

/// A stand-in for `edge-spool` that says `Stored` to every message. It ends with the test program.
fn serve_spool(place: &Place) {
    let listener = UnixListener::bind(place.root().join(SPOOL).join("socket")).unwrap();
    thread::spawn(move || {
        for stream in listener.incoming() {
            store(stream.unwrap());
        }
    });
}

fn store(mut stream: UnixStream) {
    let mut buffer = vec![0; 1 << 16];
    let mut last = Vec::new();
    while !last.ends_with(&COMMIT) {
        let read = stream.read(&mut buffer).unwrap();
        assert_ne!(read, 0, "no Commit");
        last.extend(&buffer[..read]);
        last.drain(..last.len().saturating_sub(COMMIT.len()));
    }
    stream.write_all(&STORED).unwrap();
}

/// The confined program, which is killed at the end.
struct Daemon<'a> {
    place: &'a Place,
    child: Child,
    port: u16,
}

impl<'a> Daemon<'a> {
    fn start(place: &'a Place, dns: &str) -> Self {
        Self::start_with(place, dns, &[])
    }

    fn start_with(place: &'a Place, dns: &str, with: &[&str]) -> Self {
        let file = |name| File::create(place.root().join(name)).unwrap();
        let child = place
            .program("the daemon")
            .env(DNS_PORT, dns)
            .envs(with.iter().map(|name| (name, "1")))
            .env(
                SPOOL_UID,
                fs::metadata(place.root()).unwrap().uid().to_string(),
            )
            .stdout(file("said"))
            .stderr(file("log"))
            .spawn()
            .unwrap();
        let mut daemon = Self {
            place,
            child,
            port: 0,
        };
        let end = Instant::now() + MINUTE;
        while daemon.port == 0 {
            daemon.still_runs();
            assert!(Instant::now() < end, "it does not start");
            thread::sleep(Duration::from_millis(5));
            let said = daemon.read("said");
            let mut lines = said.split_inclusive('\n');
            let port = lines.find_map(|line| line.strip_prefix("port ")?.strip_suffix('\n'));
            daemon.port = port.map_or(0, |port| port.parse().unwrap());
        }
        daemon
    }

    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.place.root().join(name)).unwrap()
    }

    fn still_runs(&mut self) {
        if let Some(status) = self.child.try_wait().unwrap() {
            let (said, log) = (self.read("said"), self.read("log"));
            panic!("it ended: {}\n{said}\n{log}", why(status));
        }
    }

    /// A client that has its greeting. The listener may be a moment behind its port.
    fn greeted(&mut self) -> Client {
        let end = Instant::now() + MINUTE;
        loop {
            self.still_runs();
            if let Ok(stream) = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port)) {
                stream.set_read_timeout(Some(MINUTE)).unwrap();
                let mut client = Client(stream);
                client.expect("220 edge.example\r\n");
                return client;
            }
            assert!(Instant::now() < end, "it does not listen");
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// A whole session. After the last exchange the edge closes.
    fn talk(&mut self, exchanges: &[(&str, &str)]) {
        let mut client = self.greeted();
        for (bytes, reply) in exchanges {
            client.say(bytes, reply);
        }
        client.expect_end();
        self.still_runs();
    }
}

impl Drop for Daemon<'_> {
    fn drop(&mut self) {
        self.child.kill().ok();
        self.child.wait().ok();
    }
}

struct Client<S = TcpStream>(S);

impl<S: Read + Write> Client<S> {
    fn say(&mut self, bytes: &str, reply: &str) {
        self.0.write_all(bytes.as_bytes()).unwrap();
        self.expect(reply);
    }

    fn expect(&mut self, reply: &str) {
        let mut got = vec![0; reply.len()];
        self.0.read_exact(&mut got).unwrap();
        assert_eq!(String::from_utf8_lossy(&got), reply);
    }

    fn expect_end(&mut self) {
        let mut rest = String::new();
        self.0.read_to_string(&mut rest).unwrap();
        assert_eq!(rest, "");
    }
}

type Exchange = (&'static str, &'static str);

const EHLO: Exchange = (
    "EHLO client.example\r\n",
    "250-edge.example\r\n250-PIPELINING\r\n250-SIZE 52428800\r\n250-8BITMIME\r\n\
     250-SMTPUTF8\r\n250-ENHANCEDSTATUSCODES\r\n250-CHUNKING\r\n250 STARTTLS\r\n",
);
const MAIL: Exchange = ("MAIL FROM:<a@example.org>\r\n", "250 2.1.0\r\n");
const RCPT: Exchange = ("RCPT TO:<b@example.com>\r\n", "250 2.1.5\r\n");
const DATA: Exchange = ("DATA\r\n", "354 Start mail input\r\n");
const HI: Exchange = ("Hi\r\n.\r\n", "250 2.6.0\r\n");
const QUIT: Exchange = ("QUIT\r\n", "221 2.0.0 edge.example\r\n");

/// "The swaks list" of card T12c, as `listener::tests::cases` has it, but for the numbers 6, 12 and 15.
const CASES: [(u8, &[Exchange]); 16] = [
    (1, &[EHLO, MAIL, RCPT, DATA, HI, QUIT]),
    (
        2,
        &[
            ("HELO client.example\r\n", "250 edge.example\r\n"),
            MAIL,
            RCPT,
            DATA,
            HI,
            QUIT,
        ],
    ),
    (
        3,
        &[
            EHLO,
            MAIL,
            RCPT,
            ("BDAT 3\r\nHi\r", "250 2.0.0\r\n"),
            ("BDAT 1 LAST\r\n\n", "250 2.6.0\r\n"),
            QUIT,
        ],
    ),
    (
        4,
        &[
            EHLO,
            (
                "MAIL FROM:<a@example.org>\r\nRCPT TO:<b@example.com>\r\nDATA\r\n",
                "250 2.1.0\r\n250 2.1.5\r\n354 Start mail input\r\n",
            ),
            HI,
            QUIT,
        ],
    ),
    (
        5,
        &[
            EHLO,
            ("MAIL FROM:<>\r\n", "250 2.1.0\r\n"),
            RCPT,
            DATA,
            HI,
            QUIT,
        ],
    ),
    (
        7,
        &[
            EHLO,
            MAIL,
            ("RCPT TO:<unknown@example.com>\r\n", "550 5.1.1\r\n"),
            RCPT,
            DATA,
            HI,
            QUIT,
        ],
    ),
    (
        8,
        &[
            EHLO,
            MAIL,
            ("RCPT TO:<nokey@example.com>\r\n", "451 4.7.0\r\n"),
            QUIT,
        ],
    ),
    (
        9,
        &[
            EHLO,
            MAIL,
            ("RCPT TO:<Postmaster>\r\n", "250 2.1.5\r\n"),
            DATA,
            (HI.0, "451 4.7.0\r\n"),
            QUIT,
        ],
    ),
    (
        10,
        &[
            EHLO,
            ("MAIL FROM:<@r.example:a@example.org>\r\n", "250 2.1.0\r\n"),
            (
                "RCPT TO:<@r.example,@s.example:b@example.com>\r\n",
                "250 2.1.5\r\n",
            ),
            DATA,
            HI,
            QUIT,
        ],
    ),
    (
        11,
        &[
            EHLO,
            (
                "MAIL FROM:<a@example.org> SIZE=52428801\r\n",
                "552 5.3.4\r\n",
            ),
            QUIT,
        ],
    ),
    (
        13,
        &[
            EHLO,
            ("MAIL FROM:<a@example.org> FOO=1\r\n", "555 5.5.4\r\n"),
            (
                "MAIL FROM:<a@example.org> SIZE=1 SIZE=1\r\n",
                "501 5.5.4\r\n",
            ),
            QUIT,
        ],
    ),
    (
        14,
        &[
            EHLO,
            MAIL,
            RCPT,
            DATA,
            HI,
            MAIL,
            RCPT,
            DATA,
            HI,
            MAIL,
            RCPT,
            DATA,
            HI,
            (MAIL.0, "421 4.3.2 edge.example\r\n"),
        ],
    ),
    (
        16,
        &[
            EHLO,
            ("VRFY b\r\n", "252 2.5.0\r\n"),
            ("AUTH PLAIN\r\n", "500 5.5.2\r\n"),
            QUIT,
        ],
    ),
    (
        17,
        &[
            EHLO,
            MAIL,
            RCPT,
            DATA,
            ("..dot\r\n.\r\n", "250 2.6.0\r\n"),
            QUIT,
        ],
    ),
    (
        18,
        &[
            EHLO,
            MAIL,
            RCPT,
            DATA,
            ("Hi\nyou\r\n.\r\n", "554 5.5.2\r\n"),
        ],
    ),
    (
        19,
        &[EHLO, MAIL, RCPT, ("DATA\r\nHi\r\n.\r\n", "554 5.5.1\r\n")],
    ),
];

#[test]
fn a_confined_edge_has_the_sessions_of_the_list() {
    let place = Place::new();
    let (udp, tcp, dns) = both();
    let _asked = serve_dns(udp, Some(tcp));
    serve_spool(&place);
    write_routes(place.root());
    let mut edge = Daemon::start_with(&place, &dns, &[WITH_ROUTES]);
    for (number, exchanges) in CASES {
        println!("case {number}");
        edge.talk(exchanges);
    }
    // The program has answered, so it is past what it reads before it listens.
    assert!(edge.read("said").contains("routes read"));

    println!("case 6");
    let line = |number| format!("RCPT TO:<r{number}@example.com>\r\n");
    let lines: Vec<_> = (1..=101).map(line).collect();
    let mut recipients: Vec<_> = lines.iter().map(|line| (&**line, RCPT.1)).collect();
    recipients[100].1 = "452 4.5.3\r\n";
    edge.talk(&[&[EHLO, MAIL], &*recipients, &[DATA, HI, QUIT]].concat());

    // Case 15, and each of the five goes on. The place of a session that has just ended may not be free yet.
    thread::sleep(Duration::from_millis(1500));
    let mut five: Vec<_> = (0..5).map(|_| edge.greeted()).collect();
    let mut sixth = TcpStream::connect((Ipv4Addr::LOCALHOST, edge.port)).unwrap();
    let mut said = String::new();
    sixth.read_to_string(&mut said).unwrap();
    assert_eq!(said, "421 4.3.2 edge.example\r\n");
    for client in &mut five {
        for (bytes, reply) in [EHLO, MAIL, RCPT, DATA, HI, QUIT] {
            client.say(bytes, reply);
        }
    }
    edge.still_runs();

    // The first line is that of the version, and it says what limits no port here.
    let log = edge.read("log");
    let first = log.lines().next().unwrap();
    let (abi, (_, message)) = (abi(), line_of(abi()));
    let expected = format!("message={message:?} abi=\"{abi}\"");
    assert!(first.ends_with(&expected), "{log}");
    assert!(log.contains("message=\"session ended\""), "{log}");
}

/// The signed message of RFC 8463, A.3.
fn signed() -> String {
    let text = include_str!("../../../../vectors/third-party/authcheck/rfc8463.txt");
    let (_, rest) = text.rsplit_once("A.3.  Signed Message").unwrap();
    let lines: Vec<_> = rest
        .split_once("Author's Address")
        .unwrap()
        .0
        .lines()
        .collect();
    let start = lines.iter().position(|line| line.contains("a=ed25519"));
    let message = lines[start.unwrap()..].join("\r\n");
    format!("{}\r\n", message.replace("\r\n   ", "\r\n").trim())
}

/// The resolver over UDP and, for the answer that was cut short, over TCP.
#[test]
fn a_confined_edge_checks_a_message_with_the_dns() {
    let place = Place::new();
    let (udp, tcp, dns) = both();
    let asked = serve_dns(udp, Some(tcp));
    serve_spool(&place);
    let mut edge = Daemon::start(&place, &dns);
    let message = format!("{}.\r\n", signed());
    let mail = ("MAIL FROM:<a@football.example.com>\r\n", MAIL.1);
    edge.talk(&[EHLO, mail, RCPT, DATA, (&message, HI.1), QUIT]);
    let said = edge.read("said");
    assert!(
        said.contains("checked: spf Pass, dkim [Pass, PermError], dmarc Pass\n"),
        "{said}"
    );
    let asked = [0, 1].map(|at| asked[at].load(Ordering::Relaxed));
    assert_eq!(asked, [4, 1]);
}

/// 50 MiB, the largest that is taken, and one byte more (case 12).
#[test]
fn a_confined_edge_takes_the_largest_message() {
    let place = Place::new();
    let (udp, tcp, dns) = both();
    let _asked = serve_dns(udp, Some(tcp));
    serve_spool(&place);
    let mut edge = Daemon::start(&place, &dns);
    for (length, reply) in [(52_428_800, HI.1), (52_428_801, "552 5.3.4\r\n")] {
        let message = format!("{}\r\n.\r\n", "a".repeat(length - 2));
        edge.talk(&[EHLO, MAIL, RCPT, DATA, (&message, reply), QUIT]);
    }
    let said = edge.read("said");
    assert!(said.contains("52428800 bytes: Stored\n"), "{said}");
}

/// Card T12c4c, test 14: the thread of the check and all that runs on it, confined. Two messages that pass, a large one
/// among them, and one with a blocked name, one after the other through the one slot. The weights are made up.
#[test]
fn a_confined_edge_judges_a_message() {
    let place = Place::new();
    let (udp, tcp, dns) = both();
    let _asked = serve_dns(udp, Some(tcp));
    serve_spool(&place);
    let mut edge = Daemon::start_with(&place, &dns, &[JUDGES]);
    let small = "Content-Type: a/b; name=a.pdf\r\n\r\nx\r\n.\r\n";
    let large = format!(
        "Subject: x\r\n\r\n{}.\r\n",
        "0123456789abc\r\n".repeat(1 << 21)
    );
    let blocked = "Content-Type: a/b; name=a.exe\r\n\r\nx\r\n.\r\n";
    for message in [small, &large, blocked] {
        edge.talk(&[EHLO, MAIL, RCPT, DATA, (message, HI.1), QUIT]);
    }
    let said = edge.read("said");
    let judged: Vec<_> = said
        .lines()
        .filter(|line| line.starts_with("judged: "))
        .collect();
    let passed = "judged: Ok(Checked { mailbox: Inbox, spam_score: 0, .. })";
    assert_eq!(
        judged,
        [passed, passed, "judged: Err(Attachment)"],
        "{said}"
    );
}

/// What only a failure reaches: no spool, a dead one, no DNS over TCP, and a client that leaves.
#[test]
fn a_confined_edge_outlives_the_failures_of_the_others() {
    let place = Place::new();
    let (udp, tcp, dns) = both();
    drop(tcp);
    let _asked = serve_dns(udp, None);
    let mut edge = Daemon::start(&place, &dns);
    let mail = ("MAIL FROM:<a@football.example.com>\r\n", MAIL.1);
    let refused = (HI.0, "452 4.3.1\r\n");
    edge.talk(&[EHLO, mail, RCPT, DATA, refused, QUIT]);
    // Nobody listens behind it any more.
    drop(UnixListener::bind(place.root().join(SPOOL).join("socket")).unwrap());
    edge.talk(&[EHLO, MAIL, RCPT, DATA, refused, QUIT]);

    for how in [Shutdown::Write, Shutdown::Both] {
        let mut client = edge.greeted();
        for (bytes, reply) in [EHLO, MAIL, RCPT, DATA] {
            client.say(bytes, reply);
        }
        client.0.write_all(b"Hi\r\n").unwrap();
        client.0.shutdown(how).unwrap();
    }
    // The service manager starts the spool again.
    fs::remove_file(place.root().join(SPOOL).join("socket")).unwrap();
    serve_spool(&place);
    edge.talk(&[EHLO, MAIL, RCPT, DATA, HI, QUIT]);
}

/// Card T12c2a, test 13: the connection to the key daemon, the handshake's thread and the handshake, confined.
#[test]
fn a_confined_edge_starts_tls() {
    let place = Place::new();
    let _keyd = Keyd::start(&place.root().join(KEYD).join("socket"), &[]);
    let (udp, tcp, dns) = both();
    let _asked = serve_dns(udp, Some(tcp));
    serve_spool(&place);
    let mut edge = Daemon::start_with(&place, &dns, &[WITH_TLS]);
    let mut secure = secured(&mut edge);
    let offered = EHLO.1.replace("250 STARTTLS", "250 REQUIRETLS");
    secure.say(EHLO.0, &offered);
    for (bytes, reply) in [MAIL, RCPT, DATA, HI, QUIT] {
        secure.say(bytes, reply);
    }
    secure.expect_end();
    edge.still_runs();
}

/// `STARTTLS` and its reply, then the client's side of the handshake.
fn starttls(edge: &mut Daemon<'_>) -> (rustls::ClientConnection, TcpStream) {
    let mut plain = edge.greeted();
    plain.say(EHLO.0, EHLO.1);
    plain.say("STARTTLS\r\n", "220 Ready to start TLS\r\n");
    let name = "edge.test".try_into().unwrap();
    let config = Arc::new(client_config(None, None));
    let tls = rustls::ClientConnection::new(config, name).unwrap();
    (tls, plain.0)
}

/// A handshake that must succeed.
fn secured(
    edge: &mut Daemon<'_>,
) -> Client<rustls::StreamOwned<rustls::ClientConnection, TcpStream>> {
    let (mut tls, mut stream) = starttls(edge);
    if let Err(error) = tls.complete_io(&mut stream) {
        // A call that the filter ends it for shows here, with its number.
        thread::sleep(Duration::from_millis(500));
        edge.still_runs();
        panic!("no handshake: {error}\n{}", edge.read("log"));
    }
    Client(rustls::StreamOwned::new(tls, stream))
}

/// Beside test 13: what only a failure of TLS reaches, confined. No daemon, then a refused signature.
#[test]
fn a_confined_edge_outlives_a_tls_that_fails() {
    let place = Place::new();
    let (udp, tcp, dns) = both();
    let _asked = serve_dns(udp, Some(tcp));
    serve_spool(&place);
    let mut edge = Daemon::start_with(&place, &dns, &[WITH_TLS]);
    let no_tls = ("STARTTLS\r\n", "454 4.7.0\r\n");
    let noop = ("NOOP\r\n", "250 2.0.0\r\n");
    edge.talk(&[EHLO, no_tls, noop, MAIL, RCPT, DATA, HI, QUIT]);

    let keyd = Keyd::start(&place.root().join(KEYD).join("socket"), &[Does::Refuses]);
    let (mut tls, mut stream) = starttls(&mut edge);
    let error = tls.complete_io(&mut stream).unwrap_err();
    // Ended by the edge, not by the client's own limit on a read.
    assert!(
        !matches!(
            error.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        ),
        "{error}"
    );
    let requests = runtime().block_on(keyd.ended(1));
    assert!(!requests[0].is_empty(), "not asked");
    edge.still_runs();

    // The next connection to the daemon signs.
    let mut secure = secured(&mut edge);
    secure.say(QUIT.0, QUIT.1);
    secure.expect_end();
    edge.still_runs();
}

/// Card T12c5b1, test 6: a signature that never comes ends the handshake at its limit, confined.
#[test]
fn a_confined_edge_outlives_a_late_signature() {
    let place = Place::new();
    let keyd = Keyd::start(&place.root().join(KEYD).join("socket"), &[Does::Silent]);
    let (udp, tcp, dns) = both();
    let _asked = serve_dns(udp, Some(tcp));
    serve_spool(&place);
    let mut edge = Daemon::start_with(&place, &dns, &[WITH_TLS, SMALL_LIMITS]);
    let (mut tls, mut stream) = starttls(&mut edge);
    let error = tls.complete_io(&mut stream).unwrap_err();
    assert!(
        !matches!(
            error.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        ),
        "{error}"
    );
    assert!(
        !runtime().block_on(keyd.ended(1))[0].is_empty(),
        "not asked"
    );
    edge.still_runs();
    let mut secure = secured(&mut edge);
    secure.say(QUIT.0, QUIT.1);
    secure.expect_end();
    edge.still_runs();
}

/// Card T12c5b1, test 6: a client that sends nothing is ended at the handshake's limit, confined.
#[test]
fn a_confined_edge_outlives_a_client_that_sends_nothing() {
    let place = Place::new();
    let _keyd = Keyd::start(&place.root().join(KEYD).join("socket"), &[]);
    let (udp, tcp, dns) = both();
    let _asked = serve_dns(udp, Some(tcp));
    serve_spool(&place);
    let mut edge = Daemon::start_with(&place, &dns, &[WITH_TLS, SMALL_LIMITS]);
    let (_tls, mut stream) = starttls(&mut edge);
    let started = Instant::now();
    let mut said = Vec::new();
    stream.read_to_end(&mut said).unwrap();
    assert!(said.is_empty(), "{said:?}");
    assert!(started.elapsed() >= Duration::from_secs(2), "ended early");
    edge.still_runs();
    let mut secure = secured(&mut edge);
    secure.say(QUIT.0, QUIT.1);
    secure.expect_end();
    edge.still_runs();
}

/// Test 4. The first thread is that of the test program, which was there before `confine`: it is taken in too.
#[test]
fn every_thread_is_confined_and_has_no_capability() {
    let place = Place::new();
    let mut edge = Daemon::start(&place, "53");
    let _client = edge.greeted();

    let mut confined = 0;
    for thread in fs::read_dir(format!("/proc/{}/task", edge.child.id())).unwrap() {
        let status = fs::read_to_string(thread.unwrap().path().join("status")).unwrap();
        let field = |name: &str| {
            let line = status.lines().find_map(|line| line.strip_prefix(name));
            line.unwrap().trim_start_matches(':').trim().to_owned()
        };
        assert_eq!(field("Seccomp"), "2");
        assert_eq!(field("NoNewPrivs"), "1");
        for set in ["CapInh", "CapPrm", "CapEff", "CapAmb"] {
            assert_eq!(field(set), "0000000000000000", "{set}");
        }
        confined += 1;
    }
    // The harness, the edge and the log.
    assert_eq!(confined, 3);
    edge.still_runs();
}
