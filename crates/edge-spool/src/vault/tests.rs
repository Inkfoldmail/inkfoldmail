//! The connector against a vault and a daemon of the test, on real sockets. Every key comes from a seed here, every
//! certificate is made here, and the provider of `rustls` signs for the stand-in daemon.
//!
//! The vault and the daemon are threads, because the signer makes the thread of the edge stand still.

use std::collections::HashMap;
use std::fs::{self, DirBuilder, Permissions};
use std::future::{Future, poll_fn};
use std::io::{self as std_io, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream as BlockingTcp};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream as BlockingUnix};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::TryRecvError;
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::task::Poll;
use std::thread;
use std::time::{Duration, Instant};

use inkfold_evp::{
    Ack, Budget, Deliver, EdgeSig, EdgeToVault, HANDSHAKE, KeydToSpool, LARGEST_FRAME,
    LARGEST_PIECE, LinkSignature, PROTO, Piece, Record, Refusal, SessionToSpool, SpoolToKeyd, Uuid,
    VaultToEdge, Welcome, vault_side,
};
use inkfold_spool::{Spool, VspHeader};
use inkfold_testkit::certificate;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::server::ServerSessionMemoryCache;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::sign::{SigningKey, SingleCertAndKey};
use rustls::version::TLS13;
use rustls::{
    DigitallySignedStruct, DistinguishedName, PeerIncompatible, ServerConfig, ServerConnection,
    SignatureScheme, StreamOwned,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::select;
use tokio::time::{sleep, timeout};

use super::*;
use crate::attempts::{Notice, keep_up};
use crate::link::tests::fakes::{Body, FakePort, SMALL};
use crate::link::{End, Link, Times};
use crate::port::{OFFERED, SpoolPort};
use crate::service::{self, Calls};
use crate::socket::EDGE_KEYD;
use crate::stop::Stop;
use crate::{receive, socket};

/// Deliverable 5 of card T15g3b: the stream is TLS over the socket and nothing else. A buffered writer of any size
/// around it does not compile here; a small one cannot be seen by behaviour.
const _: fn(<Vault as Connect>::Stream) -> TlsStream<TcpStream> = |stream| stream;

/// The seeds of the keys. `OTHER` is pinned by nobody.
pub const EDGE: u8 = 1;
pub const VAULT: u8 = 2;
const OTHER: u8 = 3;

/// Longer than anything here takes. No test waits for it to pass.
const GUARD: Duration = Duration::from_secs(60);
const MS: Duration = Duration::from_millis(1);

const PKCS8: &[u8] = b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20";
const PKCS8_P256: &[u8] =
    b"\x30\x41\x02\x01\x00\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\
      \x03\x01\x07\x04\x27\x30\x25\x02\x01\x01\x04\x20";
const HELLO: [u8; 6] = [0, 0, 0, 2, 1, 1];
const WELCOME: [u8; 6] = [0, 0, 0, 2, 0x81, 1];
/// A `SignLink` with the 48 bytes of SHA-384, which the suite that `rustls` takes has.
const REQUEST: usize = 54;

fn load(pkcs8: &[u8], seed: u8) -> Arc<dyn SigningKey> {
    let key = PrivatePkcs8KeyDer::from([pkcs8, &[seed; 32]].concat());
    default_provider()
        .key_provider
        .load_private_key(key.into())
        .unwrap()
}

fn key(seed: u8) -> Arc<dyn SigningKey> {
    load(PKCS8, seed)
}

fn shown(key: &dyn SigningKey) -> CertificateDer<'static> {
    let spki = key.public_key().unwrap().to_vec();
    certificate(&spki, ["261201000000Z", "361201000000Z"]).into()
}

pub fn cert(seed: u8) -> CertificateDer<'static> {
    shown(&*key(seed))
}

fn pin(seed: u8) -> Pin {
    Pin::of(&cert(seed)).unwrap()
}

fn own(seed: u8) -> Arc<CertifiedKey> {
    Arc::new(CertifiedKey::new(vec![cert(seed)], key(seed)))
}

/// The vault that shows the key `shows` and takes the edge with the key `edge`.
fn vault_config(edge: u8, shows: u8) -> ServerConfig {
    vault_side(vec![pin(edge)], own(shows)).unwrap()
}

pub fn good_vault() -> Arc<ServerConfig> {
    Arc::new(vault_config(EDGE, VAULT))
}

pub fn connector(port: u16, daemon: PathBuf, daemon_uid: u32) -> Vault {
    let address = (Ipv4Addr::LOCALHOST, port).into();
    Vault::new(address, &cert(VAULT), cert(EDGE), daemon, daemon_uid).unwrap()
}

/// A directory of this test's own, and the user that the test runs as.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let number = NEXT.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!("t15g-{}-{number}", std::process::id()));
        fs::remove_dir_all(&root).ok();
        DirBuilder::new().mode(0o755).create(&root).unwrap();
        Self(root)
    }

    fn uid(&self) -> u32 {
        fs::metadata(&self.0).unwrap().uid()
    }

    fn daemon(&self) -> PathBuf {
        self.0.join("k")
    }

    fn spool(&self) -> PathBuf {
        let spool = self.0.join("spool");
        for directory in ["", "tmp", "ready", "staging"] {
            fs::create_dir_all(spool.join(directory)).unwrap();
        }
        spool
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).ok();
    }
}

// The daemon.

#[derive(Clone, Copy)]
pub enum Answers {
    Signs,
    Refuses(Refusal),
    /// The first connection is refused, every other one signed.
    #[cfg_attr(
        not(target_os = "linux"),
        expect(
            dead_code,
            reason = "only the sandbox tests, which are Linux's, use it"
        )
    )]
    SignsAfterOneRefusal,
    Closes,
    Silent,
}

enum Event {
    /// A request is there, whole.
    Asked(Instant),
    /// The edge has closed: all that it sent.
    Gone(Vec<u8>),
    /// The edge did not close within the stand-in's own time limit.
    Kept,
}

/// The stand-in for `edge-keyd`.
pub struct Keyd {
    events: mpsc::Receiver<Event>,
    connections: Arc<AtomicUsize>,
}

impl Keyd {
    pub fn start(path: &Path, answers: Answers) -> Self {
        let listener = UnixListener::bind(path).unwrap();
        let (send, events) = mpsc::channel();
        let connections = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&connections);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let earlier = count.fetch_add(1, Ordering::SeqCst);
                let answers = match answers {
                    Answers::SignsAfterOneRefusal if earlier == 0 => {
                        Answers::Refuses(Refusal::Failed)
                    }
                    Answers::SignsAfterOneRefusal => Answers::Signs,
                    other => other,
                };
                let send = send.clone();
                thread::spawn(move || serve_one(stream.unwrap(), answers, &send));
            }
        });
        Self {
            events,
            connections,
        }
    }

    /// The next connection that ended.
    pub fn gone(&self) -> Vec<u8> {
        self.gone_within(GUARD)
    }

    fn gone_within(&self, limit: Duration) -> Vec<u8> {
        loop {
            let event = self.events.recv_timeout(limit);
            match event.expect("the edge did not close the daemon's connection") {
                Event::Gone(bytes) => return bytes,
                Event::Kept => panic!("the edge kept the daemon's connection open"),
                Event::Asked(_) => {}
            }
        }
    }

    #[cfg(target_os = "linux")]
    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    fn asked(&self) -> Instant {
        loop {
            if let Event::Asked(at) = self.events.recv_timeout(GUARD).unwrap() {
                return at;
            }
        }
    }
}

fn serve_one(mut stream: BlockingUnix, answers: Answers, send: &mpsc::Sender<Event>) {
    // The other side may have closed already, and then the reads end at once.
    stream.set_read_timeout(Some(GUARD)).ok();
    let mut got = Vec::new();
    let mut part = [0; 256];
    let hash = loop {
        let mut budget = Budget::new(SpoolToKeyd::LARGEST_FRAME);
        if let Some((SpoolToKeyd::SignLink(asked), _)) =
            SpoolToKeyd::read(&got, &mut budget).unwrap()
        {
            break asked.transcript_hash.to_vec();
        }
        match stream.read(&mut part) {
            Ok(count @ 1..) => got.extend(&part[..count]),
            last => return drop(send.send(over(got, &last))),
        }
    };
    send.send(Event::Asked(Instant::now())).ok();
    let answer = match answers {
        Answers::Signs => {
            let mut message = vec![0x20; 64];
            message.extend(b"TLS 1.3, client CertificateVerify\0");
            message.extend(hash);
            let signer = key(EDGE).choose_scheme(&[SignatureScheme::ED25519]);
            let signature = signer.unwrap().sign(&message).unwrap();
            let (one, two) = signature.split_at(32);
            let signature = [one.try_into().unwrap(), two.try_into().unwrap()];
            Some(KeydToSpool::LinkSignature(LinkSignature { signature }))
        }
        Answers::Refuses(code) => Some(KeydToSpool::Refused(code)),
        Answers::Closes => {
            stream.shutdown(Shutdown::Write).ok();
            None
        }
        Answers::Silent => None,
        Answers::SignsAfterOneRefusal => {
            unreachable!("`Keyd::start` has turned it into one of the two")
        }
    };
    if let Some(answer) = answer {
        let mut bytes = Vec::new();
        answer.write(&mut bytes).unwrap();
        stream.write_all(&bytes).unwrap();
    }
    let mut last = stream.read(&mut part);
    while let Ok(count @ 1..) = last {
        got.extend(&part[..count]);
        last = stream.read(&mut part);
    }
    send.send(over(got, &last)).ok();
}

/// What the end of the reading was: the edge's close, or the stand-in's own time limit.
fn over(got: Vec<u8>, last: &std_io::Result<usize>) -> Event {
    match last {
        Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
            Event::Kept
        }
        _ => Event::Gone(got),
    }
}

// The vault.

pub type Tls = StreamOwned<ServerConnection, BlockingTcp>;

pub fn listen() -> (TcpListener, u16) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

fn guarded(tcp: BlockingTcp) -> BlockingTcp {
    tcp.set_nonblocking(false).unwrap();
    tcp.set_read_timeout(Some(GUARD)).unwrap();
    tcp
}

pub fn accept(listener: &TcpListener) -> BlockingTcp {
    guarded(listener.accept().unwrap().0)
}

pub fn handshake(mut tcp: BlockingTcp, config: Arc<ServerConfig>) -> std_io::Result<Tls> {
    let mut connection = ServerConnection::new(config).unwrap();
    while connection.is_handshaking() {
        connection.complete_io(&mut tcp)?;
    }
    Ok(StreamOwned::new(connection, tcp))
}

fn say(tls: &mut Tls, frame: VaultToEdge<'_>) -> std_io::Result<()> {
    let mut bytes = Vec::new();
    frame.write(&mut bytes).unwrap();
    tls.write_all(&bytes)?;
    tls.flush()
}

/// Takes `Hello` and answers `Welcome`.
pub fn greet(tls: &mut Tls) {
    let mut hello = [0; 6];
    tls.read_exact(&mut hello).unwrap();
    assert_eq!(hello, HELLO);
    say(tls, VaultToEdge::Welcome(Welcome { proto: PROTO })).unwrap();
}

/// The records of a link, from behind `Welcome`: it answers each, and each `Ping`. `slow` is a wait before each read.
/// Gives the parts of each, in the order of their last byte, when there are `records` of them.
pub fn take(tls: &mut Tls, records: usize, slow: Duration) -> Vec<(Uuid, Vec<u8>)> {
    let (mut arrived, mut done) = (Vec::new(), Vec::new());
    let mut open: Option<(Ack, Uuid, usize, Vec<u8>)> = None;
    let mut part = vec![0; LARGEST_PIECE];
    while done.len() < records {
        thread::sleep(slow);
        let count = tls.read(&mut part).unwrap();
        assert_ne!(count, 0, "the edge has closed the link");
        arrived.extend(&part[..count]);
        let mut used = 0;
        while let Some((frame, size)) =
            EdgeToVault::read(&arrived[used..], &mut Budget::new(LARGEST_FRAME)).unwrap()
        {
            match frame {
                EdgeToVault::Ping => say(tls, VaultToEdge::Pong).unwrap(),
                EdgeToVault::Deliver(Deliver {
                    delivery_id,
                    account,
                    lens,
                    ..
                }) => {
                    let ack = Ack {
                        delivery_id,
                        account,
                    };
                    let length = lens.iter().map(|&len| usize::try_from(len).unwrap()).sum();
                    open = Some((ack, account, length, Vec::new()));
                }
                EdgeToVault::DeliverPiece(piece) => {
                    open.as_mut().unwrap().3.extend(piece.bytes);
                }
                _ => panic!("another frame"),
            }
            if let Some((ack, account, _, parts)) =
                open.take_if(|(_, _, length, parts)| parts.len() == *length)
            {
                say(tls, VaultToEdge::Ack(ack)).unwrap();
                done.push((account, parts));
            }
            used += size;
        }
        arrived.drain(..used);
    }
    done
}

/// Reads until the edge closes, or fails to read in another way than by time.
fn end(tcp: &mut impl Read) {
    let mut part = [0; 4096];
    loop {
        match tcp.read(&mut part) {
            Ok(0) => return,
            Ok(_) => {}
            Err(error) => {
                let kind = error.kind();
                assert!(
                    !matches!(kind, ErrorKind::WouldBlock | ErrorKind::TimedOut),
                    "the edge did not close"
                );
                return;
            }
        }
    }
}

// The spool.

/// Stores records of these sizes and gives the parts of each.
fn fill(root: &Path, sizes: &[usize]) -> (&'static Spool, HashMap<[u8; 16], Vec<u8>>) {
    // One for each call of one process, as in the tests of the port.
    static SPOOLS: [OnceLock<Spool>; 8] = [const { OnceLock::new() }; 8];
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let (spool, _) = Spool::open(root, u64::MAX).unwrap();
    let spool = SPOOLS[NEXT.fetch_add(1, Ordering::SeqCst)].get_or_init(|| spool);
    let mut stored = HashMap::new();
    let mut message = spool.message();
    for (number, &size) in sizes.iter().enumerate() {
        // As many as one message may have.
        if number % 100 == 0 && number != 0 {
            message.commit().unwrap();
            message = spool.message();
        }
        let mut delivery_id = [0; 16];
        delivery_id[..8].copy_from_slice(&u64::try_from(number).unwrap().to_be_bytes());
        let parts: Vec<u8> = (0..size)
            .map(|at| u8::try_from((at + number) % 251).unwrap())
            .collect();
        let header = VspHeader {
            delivery_id,
            account: [0xa0; 16],
            routing: b"route".to_vec(),
            seal_epoch: 1,
            lens: [0, 0, size.try_into().unwrap(), 0],
        };
        let mut writer = message.create(&header).unwrap();
        for piece in parts.chunks(LARGEST_PIECE) {
            writer = writer.write(piece).unwrap();
        }
        message = writer.finish(&[0x55; 64]).unwrap();
        stored.insert(delivery_id, parts);
    }
    message.commit().unwrap();
    (spool, stored)
}

fn files(root: &Path) -> usize {
    fs::read_dir(root.join("ready")).unwrap().count()
}

fn runtime() -> tokio::runtime::Runtime {
    let mut runtime = tokio::runtime::Builder::new_current_thread();
    runtime.enable_all().build().unwrap()
}

/// The real `keep_up` and `work` on a spool, until `done`. What the link said comes back.
fn deliver(spool: &'static Spool, vault: &Vault, done: impl Fn() -> bool) -> Vec<Notice> {
    let port = SpoolPort::new(spool, Stop::new(), Arc::<Calls>::default(), |_| {});
    let mut link = Link::new(OFFERED, 7, service_times());
    let notices = Mutex::new(Vec::new());
    let notice = |notice| notices.lock().unwrap().push(notice);
    runtime().block_on(async {
        select! {
            _ = port.work() => panic!("the spool has stopped"),
            _ = keep_up(&mut link, vault, &port, HANDSHAKE, &notice) => {}
            () = async {
                let began = Instant::now();
                while !done() {
                    assert!(began.elapsed() < GUARD, "not delivered");
                    sleep(MS).await;
                }
            } => {}
        }
    });
    notices.into_inner().unwrap()
}

fn service_times() -> Times {
    Times {
        frame: inkfold_evp::FRAME,
        ping_every: inkfold_evp::PING_EVERY,
        silent: inkfold_evp::SILENT,
    }
}

/// The step of a failed attempt, found by its type.
pub fn step(error: &io::Error) -> Step {
    *error.get_ref().unwrap().downcast_ref().unwrap()
}

async fn attempt(vault: &Vault) -> Result<TlsStream<TcpStream>, Step> {
    let attempt = timeout(GUARD, vault.connect()).await.unwrap();
    attempt.map_err(|error| step(&error))
}

/// `Hello` and `Welcome`.
async fn welcomed(stream: &mut TlsStream<TcpStream>) {
    stream.write_all(&HELLO).await.unwrap();
    stream.flush().await.unwrap();
    let mut welcome = [0; 6];
    timeout(GUARD, stream.read_exact(&mut welcome))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(welcome, WELCOME);
}

// The tests.

#[tokio::test]
async fn inv_9_a_link_comes_up_with_the_pinned_vault() {
    let dir = Dir::new();
    let keyd = Keyd::start(&dir.daemon(), Answers::Signs);
    let (listener, port) = listen();
    let vault = thread::spawn(move || {
        let mut tls = handshake(accept(&listener), good_vault()).unwrap();
        greet(&mut tls);
        let shown = tls.conn.peer_certificates().unwrap()[0].clone();
        assert_eq!(Pin::of(&shown), Ok(pin(EDGE)));
        end(&mut tls);
    });
    let connector = connector(port, dir.daemon(), dir.uid());
    let began = Instant::now();
    let mut stream = attempt(&connector).await.unwrap();
    println!("one attempt: {:?}", began.elapsed());
    welcomed(&mut stream).await;
    // One connection, one request, and nothing behind it.
    drop(stream);
    vault.join().unwrap();
    assert_eq!(keyd.gone().len(), REQUEST);
    assert_eq!(keyd.connections.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn inv_9_a_wrong_server_key_is_refused() {
    let dir = Dir::new();
    let keyd = Keyd::start(&dir.daemon(), Answers::Signs);
    let (listener, port) = listen();
    let vault = thread::spawn(move || {
        let config = Arc::new(vault_config(EDGE, OTHER));
        let mut tcp = accept(&listener);
        let mut connection = ServerConnection::new(config).unwrap();
        while connection.is_handshaking() {
            if connection.complete_io(&mut tcp).is_err() {
                break;
            }
        }
        // No handshake, so no frame.
        assert!(connection.is_handshaking());
        end(&mut tcp);
    });
    let connector = connector(port, dir.daemon(), dir.uid());
    assert_eq!(attempt(&connector).await.err(), Some(Step::Handshake));
    assert_eq!(keyd.gone(), Vec::<u8>::new());
    vault.join().unwrap();
}

#[test]
fn inv_9_a_vault_that_does_not_pin_this_edge_is_no_link() {
    let dir = Dir::new();
    let _keyd = Keyd::start(&dir.daemon(), Answers::Signs);
    let (listener, port) = listen();
    let (arrived, attempts) = mpsc::channel();
    thread::spawn(move || {
        let config = Arc::new(vault_config(OTHER, VAULT));
        loop {
            let tcp = accept(&listener);
            arrived.send(Instant::now()).unwrap();
            assert!(handshake(tcp, Arc::clone(&config)).is_err());
        }
    });
    let connector = connector(port, dir.daemon(), dir.uid());
    let port = FakePort::default();
    let mut link = Link::new(OFFERED, 7, service_times());
    let third = async {
        let mut at = Vec::new();
        while at.len() < 3 {
            match attempts.try_recv() {
                Ok(next) => at.push(next),
                Err(TryRecvError::Empty) => sleep(MS).await,
                Err(TryRecvError::Disconnected) => panic!("the vault of the test has stopped"),
            }
        }
        (at[1] - at[0], at[2] - at[1])
    };
    let (one, two) = runtime().block_on(async {
        let gaps = async {
            select! {
                _ = keep_up(&mut link, &connector, &port, HANDSHAKE, &|notice| panic!("{notice:?}")) => panic!(),
                gaps = third => gaps,
            }
        };
        timeout(GUARD, gaps).await.expect("no third attempt")
    });
    // 5 s, then 10 s: it is a failed attempt, and not a link that was up.
    assert!(two > one + Duration::from_secs(3), "{one:?} {two:?}");
}

#[tokio::test]
async fn a_second_link_shows_both_certificates_again() {
    let dir = Dir::new();
    let keyd = Keyd::start(&dir.daemon(), Answers::Signs);
    let (listener, port) = listen();
    let vault = thread::spawn(move || {
        // It would resume: only the edge's side stops that.
        let mut config = vault_config(EDGE, VAULT);
        config.send_tls13_tickets = 2;
        config.session_storage = ServerSessionMemoryCache::new(16);
        let config = Arc::new(config);
        for _ in 0..2 {
            let mut tls = handshake(accept(&listener), Arc::clone(&config)).unwrap();
            greet(&mut tls);
            assert_eq!(tls.conn.handshake_kind(), Some(rustls::HandshakeKind::Full));
            assert!(tls.conn.peer_certificates().is_some());
            end(&mut tls);
        }
    });
    let connector = connector(port, dir.daemon(), dir.uid());
    for _ in 0..2 {
        let mut stream = attempt(&connector).await.unwrap();
        welcomed(&mut stream).await;
        assert_eq!(keyd.gone().len(), REQUEST);
    }
    vault.join().unwrap();
}

/// Polls `work` so many times, with a wait behind each, and drops it then.
async fn polled<F: Future>(work: F, times: usize) -> Option<F::Output> {
    let mut work = pin!(work);
    for _ in 0..times {
        let once = poll_fn(|context| Poll::Ready(work.as_mut().poll(context))).await;
        if let Poll::Ready(done) = once {
            return Some(done);
        }
        sleep(Duration::from_millis(20)).await;
    }
    None
}

#[tokio::test]
async fn an_attempt_that_fails_is_an_error_and_closes_everything() {
    // Nobody listens.
    let dir = Dir::new();
    let (listener, port) = listen();
    drop(listener);
    let refused = connector(port, dir.daemon(), dir.uid());
    assert_eq!(attempt(&refused).await.err(), Some(Step::Vault));

    // The daemon is absent, refuses with each code, or closes. The vault sees the end.
    let cases = [
        (None, Step::Daemon),
        (
            Some(Answers::Refuses(Refusal::OverLimit)),
            Step::Sign(SignFailed::OverLimit),
        ),
        (
            Some(Answers::Refuses(Refusal::WrongValue)),
            Step::Sign(SignFailed::WrongValue),
        ),
        (
            Some(Answers::Refuses(Refusal::Failed)),
            Step::Sign(SignFailed::DaemonFailed),
        ),
        (
            Some(Answers::Refuses(Refusal::NotAllowed)),
            Step::Sign(SignFailed::Answer),
        ),
        (Some(Answers::Closes), Step::Sign(SignFailed::Closed)),
    ];
    for (answers, expected) in cases {
        let dir = Dir::new();
        let keyd = answers.map(|answers| Keyd::start(&dir.daemon(), answers));
        let (listener, port) = listen();
        let vault = thread::spawn(move || {
            let mut tcp = accept(&listener);
            assert!(
                handshake(tcp.try_clone().unwrap(), good_vault()).is_err(),
                "a link"
            );
            end(&mut tcp);
        });
        let connector = connector(port, dir.daemon(), dir.uid());
        assert_eq!(attempt(&connector).await.err(), Some(expected));
        if let Some(keyd) = keyd {
            keyd.gone();
        }
        vault.join().unwrap();
    }

    // The vault closes in the handshake.
    let dir = Dir::new();
    let keyd = Keyd::start(&dir.daemon(), Answers::Signs);
    let (listener, port) = listen();
    let vault = thread::spawn(move || drop(accept(&listener)));
    let closing = connector(port, dir.daemon(), dir.uid());
    assert_eq!(attempt(&closing).await.err(), Some(Step::Handshake));
    assert_eq!(keyd.gone(), Vec::<u8>::new());
    vault.join().unwrap();

    // The vault is silent, and the future is dropped after each number of turns.
    for times in 0..6 {
        let dir = Dir::new();
        let keyd = Keyd::start(&dir.daemon(), Answers::Signs);
        let (listener, port) = listen();
        let silent = connector(port, dir.daemon(), dir.uid());
        assert!(polled(silent.connect(), times).await.is_none());
        listener.set_nonblocking(true).unwrap();
        if let Ok((tcp, _)) = listener.accept() {
            end(&mut guarded(tcp));
        }
        // Every connection that the daemon got has ended without a byte.
        sleep(Duration::from_millis(20)).await;
        for _ in 0..keyd.connections.load(Ordering::SeqCst) {
            assert_eq!(keyd.gone(), Vec::<u8>::new());
        }
    }
}

#[test]
fn a_connector_that_can_never_work_is_not_made() {
    let dir = Dir::new();
    let p256 = || shown(&*load(PKCS8_P256, OTHER));
    let junk = || CertificateDer::from(vec![0x30, 0]);
    let made = |vault: CertificateDer<'static>, own| {
        let address = (Ipv4Addr::LOCALHOST, 1).into();
        Vault::new(address, &vault, own, dir.daemon(), 0).err()
    };
    for (vault, own, refused) in [
        (junk(), cert(EDGE), PinRefused::Certificate),
        (cert(VAULT), junk(), PinRefused::Certificate),
        (p256(), cert(EDGE), PinRefused::Key),
        (cert(VAULT), p256(), PinRefused::Key),
        (cert(VAULT), cert(VAULT), PinRefused::OwnKey),
    ] {
        assert_eq!(made(vault, own), Some(refused));
    }
    // The daemon is not there.
    assert_eq!(made(cert(VAULT), cert(EDGE)), None);
}

#[tokio::test]
async fn the_daemon_gets_no_byte_if_it_has_another_uid() {
    let dir = Dir::new();
    let keyd = Keyd::start(&dir.daemon(), Answers::Signs);
    let (_listener, port) = listen();
    let connector = connector(port, dir.daemon(), dir.uid().wrapping_add(1));
    assert_eq!(attempt(&connector).await.err(), Some(Step::DaemonUid));
    assert_eq!(keyd.gone(), Vec::<u8>::new());
}

const DAEMON_AT: &str = "T15G3B_DAEMON_AT";

/// What the test below starts under another user. In any other run it does nothing.
#[test]
fn the_daemon_program() {
    let Ok(path) = std::env::var(DAEMON_AT) else {
        return;
    };
    let keyd = Keyd::start(Path::new(&path), Answers::Silent);
    println!("\nbytes: {}", keyd.gone().len());
}

/// SCR-059, S6, with two real users. Root starts it in the `musl` job of CI.
#[tokio::test]
#[ignore = "needs root"]
async fn the_daemon_with_a_real_other_uid_gets_no_byte() {
    /// The UID of nobody on the edge.
    const NOBODY: u32 = 47_103;
    for (uid, expected, bytes) in [
        (NOBODY, Step::DaemonUid, 0),
        // The daemon is silent, so the right one is late.
        (EDGE_KEYD, Step::Sign(SignFailed::Late), REQUEST),
    ] {
        let dir = Dir::new();
        fs::set_permissions(&dir.0, Permissions::from_mode(0o777)).unwrap();
        let (module, binary) = (module_path!(), std::env::current_exe().unwrap());
        let (_, module) = module.split_once("::").unwrap();
        let mut command = Command::new(binary);
        command
            .args([
                &*format!("{module}::the_daemon_program"),
                "--exact",
                "--nocapture",
            ])
            .env(DAEMON_AT, dir.daemon())
            .stdout(Stdio::piped())
            .uid(uid)
            .gid(uid);
        let daemon = command.spawn().unwrap();
        let began = Instant::now();
        while !dir.daemon().exists() {
            assert!(began.elapsed() < GUARD);
            sleep(MS).await;
        }
        let (listener, port) = listen();
        let vault = thread::spawn(move || {
            // The daemon is silent: the edge gives up after `S`, or closes before.
            let mut tcp = accept(&listener);
            handshake(tcp.try_clone().unwrap(), good_vault()).err();
            end(&mut tcp);
        });
        let connector = connector(port, dir.daemon(), EDGE_KEYD);
        let failed = attempt(&connector).await.err();
        assert_eq!(failed, Some(expected));
        let output = daemon.wait_with_output().unwrap();
        let said = String::from_utf8_lossy(&output.stdout);
        let bytes = format!("bytes: {bytes}");
        assert!(said.lines().any(|line| line == bytes), "{said}");
        vault.join().unwrap();
    }
}

/// The frames of one message with one record, as `edge-smtpd` hands it over.
fn handed_over() -> Vec<u8> {
    let mut frames = Vec::new();
    let mut write = |frame: SessionToSpool<'_>| frame.write(&mut frames).unwrap();
    write(SessionToSpool::Record(Record {
        delivery_id: [7; 16],
        account: Uuid([0xa0; 16]),
        routing: &[1, 2, 3],
        seal_epoch: 1,
        pkesk_len: 0,
        envelope_len: 0,
        seipd_len: 12,
        previews_len: 0,
    }));
    write(SessionToSpool::Piece(Piece { bytes: &[0x11; 12] }));
    write(SessionToSpool::EdgeSig(EdgeSig {
        edge_sig: [[0x55; 32]; 2],
    }));
    write(SessionToSpool::Commit);
    frames
}

/// SCR-084. The signer makes the one thread stand still, so the listener does for `S` and no longer.
#[test]
fn a_daemon_that_never_answers_holds_up_the_listener_for_s_and_no_longer() {
    let dir = Dir::new();
    let keyd = Keyd::start(&dir.daemon(), Answers::Silent);
    let (listener, port) = listen();
    thread::spawn(move || {
        loop {
            handshake(accept(&listener), good_vault()).err();
        }
    });
    let spool = dir.spool();
    let socket = dir.0.join("d");
    DirBuilder::new().create(&socket).unwrap();
    fs::set_permissions(&socket, Permissions::from_mode(0o710)).unwrap();
    let (uid, gid) = (dir.uid(), fs::metadata(&socket).unwrap().gid());
    let routes = dir.0.join("routes");
    DirBuilder::new().create(&routes).unwrap();
    fs::set_permissions(&routes, Permissions::from_mode(0o710)).unwrap();
    let made = fs::metadata(&routes).unwrap();
    let bundles = dir.0.join("keys");
    DirBuilder::new().create(&bundles).unwrap();
    fs::set_permissions(&bundles, Permissions::from_mode(0o710)).unwrap();
    let settings = service::Settings {
        routes,
        routes_owner: (made.uid(), made.gid()),
        directory_key: [0; 32],
        install_id: [0; 16],
        keys: bundles,
        pins: Vec::new(),
        config_version: 0,
        root: spool,
        limit_bytes: 1 << 30,
        listener: receive::Settings {
            uid,
            connections: 8,
            frame: GUARD,
            message: GUARD,
            answer: GUARD,
            close: GUARD,
            between: GUARD,
        },
        slow_call: GUARD,
    };
    let connector = connector(port, dir.daemon(), uid);
    let (quit, told) = tokio::sync::oneshot::channel::<()>();
    let at = socket.clone();
    let service = thread::spawn(move || {
        let bind = || socket::bind(&at, uid, gid);
        service::run(
            settings,
            &inkfold_obs::Registry::default(),
            || bind().map(|socket| (socket, None)),
            connector,
            async { drop(told.await) },
        )
    });
    let asked = keyd.asked();
    let mut stream = BlockingUnix::connect(socket.join("socket")).unwrap();
    stream.set_read_timeout(Some(GUARD)).unwrap();
    stream.write_all(&handed_over()).unwrap();
    stream.shutdown(Shutdown::Write).unwrap();
    let mut heard = [0; 5];
    stream.read_exact(&mut heard).unwrap();
    let took = asked.elapsed();
    println!("stored {took:?} after the daemon got the request");
    assert_eq!(heard, [0, 0, 0, 1, 0xa1]);
    // Never before `S`. Below twice `S`, so that a signer made with that fails, and below the listener's 10 s.
    assert!(took >= Duration::from_millis(4900), "{took:?}");
    assert!(took <= Duration::from_secs(8), "{took:?}");
    quit.send(()).unwrap();
    service.join().unwrap();
}

/// The acceptance row of the card: the `Ack` comes right behind the last byte, while the flush can still wait.
#[test]
fn an_ack_while_the_last_flush_waits_keeps_the_link() {
    let dir = Dir::new();
    let _keyd = Keyd::start(&dir.daemon(), Answers::Signs);
    let (listener, port) = listen();
    // Below, at and far above the 64 KiB of `rustls` and the 256 KiB of the socket.
    let sizes: Vec<usize> = (0..300)
        .map(|number| match number % 25 {
            0 => 65_536,
            1 => 262_144,
            2 => 2 * LARGEST_PIECE + 1,
            12 if number < 100 => 2 << 20,
            _ => 1 + number,
        })
        .collect();
    let (spool, stored) = fill(&dir.spool(), &sizes);
    let links = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&links);
    let vault = thread::spawn(move || {
        let mut tls = handshake(accept(&listener), good_vault()).unwrap();
        count.fetch_add(1, Ordering::SeqCst);
        greet(&mut tls);
        let taken = take(&mut tls, 300, Duration::from_micros(200));
        // The link stays until the edge has deleted the last file.
        end(&mut tls);
        assert_eq!(
            listener
                .set_nonblocking(true)
                .and_then(|()| listener.accept())
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::WouldBlock)
        );
        taken
    });
    let connector = connector(port, dir.daemon(), dir.uid());
    let root = dir.0.join("spool");
    let notices = deliver(spool, &connector, || files(&root) == 0);
    assert_eq!(notices, []);
    let taken = vault.join().unwrap();
    assert_eq!(links.load(Ordering::SeqCst), 1);
    let bytes: usize = taken.iter().map(|(_, parts)| parts.len()).sum();
    assert_eq!(bytes, stored.values().map(Vec::len).sum::<usize>());
}

/// How the first link of the test below breaks.
#[derive(Clone, Copy, Debug)]
enum Breaks {
    Goodbye,
    NoGoodbye,
    Reset,
}

#[test]
fn a_tls_link_that_breaks_in_the_middle_of_a_record_loses_nothing() {
    for breaks in [Breaks::Goodbye, Breaks::NoGoodbye, Breaks::Reset] {
        let dir = Dir::new();
        let _keyd = Keyd::start(&dir.daemon(), Answers::Signs);
        let (listener, port) = listen();
        let (spool, stored) = fill(&dir.spool(), &[40 * LARGEST_PIECE]);
        let root = dir.0.join("spool");
        let at = root.clone();
        let vault = thread::spawn(move || {
            let mut tls = handshake(accept(&listener), good_vault()).unwrap();
            greet(&mut tls);
            // The `Deliver`, and a part of the first pieces.
            let mut some = vec![0; LARGEST_PIECE + 100];
            tls.read_exact(&mut some).unwrap();
            match breaks {
                Breaks::Goodbye => {
                    tls.conn.send_close_notify();
                    tls.conn.complete_io(&mut tls.sock).unwrap();
                    tls.sock.shutdown(Shutdown::Write).unwrap();
                    end(&mut tls.sock);
                }
                Breaks::NoGoodbye => {
                    tls.sock.shutdown(Shutdown::Write).unwrap();
                    end(&mut tls.sock);
                }
                // With bytes unread, a close is a reset.
                Breaks::Reset => drop(tls),
            }
            assert_eq!(files(&at), 1);
            let mut tls = handshake(accept(&listener), good_vault()).unwrap();
            greet(&mut tls);
            let taken = take(&mut tls, 1, Duration::ZERO);
            end(&mut tls);
            taken
        });
        let connector = connector(port, dir.daemon(), dir.uid());
        let notices = deliver(spool, &connector, || files(&root) == 0);
        let [Notice::Ended(ended)] = notices[..] else {
            panic!("{breaks:?}: {notices:?}");
        };
        assert_eq!(ended.why, End::Closed, "{breaks:?}");
        assert_eq!(ended.not_in_flight, 0);
        let taken = vault.join().unwrap();
        assert_eq!(stored.values().next(), Some(&taken[0].1), "{breaks:?}");
    }
}

/// Short times, so that the test can hold the thread up past the silent time.
const SHORT: Times = Times {
    frame: GUARD,
    ping_every: Duration::from_millis(200),
    silent: Duration::from_secs(1),
};

#[test]
fn a_link_that_was_held_up_past_its_silent_time_stays() {
    // A `Pong` lies in the socket, and then: the socket has room again while a write waits.
    for writes in [false, true] {
        let dir = Dir::new();
        let _keyd = Keyd::start(&dir.daemon(), Answers::Signs);
        let (listener, port) = listen();
        let (said, mut heard) = tokio::sync::mpsc::unbounded_channel();
        let (go, told) = mpsc::channel::<()>();
        let (sent, lies) = mpsc::channel::<()>();
        thread::spawn(move || {
            let mut tls = handshake(accept(&listener), good_vault()).unwrap();
            greet(&mut tls);
            if writes {
                told.recv().unwrap();
            }
            let mut piece = vec![0; LARGEST_PIECE];
            let mut pongs = 0;
            let mut ping = Vec::new();
            EdgeToVault::Ping.write(&mut ping).unwrap();
            while let Ok(count @ 1..) = tls.read(&mut piece) {
                if !writes && piece[..count].ends_with(&ping) {
                    // The first answer waits until the edge is no longer polled, so that it cannot read it early.
                    if pongs == 0 {
                        said.send(()).unwrap();
                        told.recv().unwrap();
                    }
                    say(&mut tls, VaultToEdge::Pong).unwrap();
                    pongs += 1;
                    if pongs == 1 {
                        sent.send(()).unwrap();
                    }
                }
            }
        });
        let connector = connector(port, dir.daemon(), dir.uid());
        let port = FakePort::default();
        if writes {
            port.body(
                1,
                Body {
                    size: 32 << 20,
                    ..SMALL
                },
            );
            port.add([1]);
        }
        runtime().block_on(async {
            let mut stream = attempt(&connector).await.unwrap();
            welcomed(&mut stream).await;
            let mut link = Link::new(OFFERED, 7, SHORT);
            let mut serve = pin!(link.serve(stream, &port, &|_| {}));
            if writes {
                // The vault reads nothing, so the write waits.
                assert!(timeout(SHORT.silent / 2, &mut serve).await.is_err());
                go.send(()).unwrap();
            } else {
                select! {
                    ended = &mut serve => panic!("{ended:?}"),
                    _ = heard.recv() => {}
                }
                go.send(()).unwrap();
                lies.recv().unwrap();
            }
            thread::sleep(SHORT.silent * 3 / 2);
            let after = timeout(SHORT.silent / 2, &mut serve).await;
            assert!(after.is_err(), "writes {writes}: {after:?}");
        });
    }
}

/// The kernel reports another size for the limited socket, and a sender whose vault does not read stops.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn the_send_buffer_has_its_limit() {
    let (listener, port) = listen();
    let address = (Ipv4Addr::LOCALHOST, port).into();
    let limited = tcp_socket(address).unwrap();
    let plain = TcpSocket::new_v4().unwrap();
    let sizes = (
        limited.send_buffer_size().unwrap(),
        plain.send_buffer_size().unwrap(),
    );
    println!("send buffer, limited and plain: {sizes:?}");
    assert_ne!(sizes.0, sizes.1);
    let mut stream = limited.connect(address).await.unwrap();
    let _vault = accept(&listener);
    let mut sent = 0;
    while let Ok(Ok(count)) = timeout(Duration::from_secs(1), stream.write(&[0; 4096])).await {
        sent += count;
        assert!(sent < 64 << 20, "no end");
    }
    println!("a sender gets rid of {sent} bytes to a peer that does not read");
    // What the peer's kernel holds is in it too, so the bound is wide. Without the limit: megabytes.
    assert!(sent < 1 << 20, "{sent}");
}

/// Deliverable 5: nothing between the frame writer and the socket buffers without bound. A vault that reads nothing
/// stops a write, on the real connector's stream, after a bounded number of bytes.
#[tokio::test]
async fn a_write_to_a_vault_that_reads_nothing_stops() {
    /// Holds SCR-055's `SILENT`: 1,048,576 bytes in 90 s are 0.093 Mbit/s, below 0.14. Measured: 742,762 on a
    /// development machine that is not Linux, 653,128 on Linux. A writer of 16 MiB in between takes 16,777,216, a
    /// send buffer of 4 MiB over 4 MiB.
    const BOUND: usize = 1 << 20;
    let dir = Dir::new();
    let _keyd = Keyd::start(&dir.daemon(), Answers::Signs);
    let (listener, port) = listen();
    let (quit, told) = mpsc::channel::<()>();
    let vault = thread::spawn(move || {
        let mut tls = handshake(accept(&listener), good_vault()).unwrap();
        greet(&mut tls);
        // It holds the stream and reads nothing more.
        told.recv().ok();
    });
    let connector = connector(port, dir.daemon(), dir.uid());
    let mut stream = attempt(&connector).await.unwrap();
    welcomed(&mut stream).await;
    let mut sent = 0;
    // Only the wait ends it: an error or a write of nothing fails.
    while let Ok(count) = timeout(Duration::from_secs(1), stream.write(&[0; 4096])).await {
        let count = count.unwrap();
        assert_ne!(count, 0);
        sent += count;
        assert!(sent < BOUND, "{sent} bytes and no end");
    }
    println!("{sent}");
    drop(quit);
    vault.join().unwrap();
}

/// SCR-055, section 5, and L-8: the socket is asked for 262,144. Linux reports twice what it takes, and takes no more
/// than the host's limit; elsewhere the number is read back as asked. A constant of 4 MiB fails both assertions.
#[test]
fn the_send_buffer_is_asked_for_with_262_144() {
    assert_eq!(SEND_BUFFER, 262_144);
    let socket = tcp_socket((Ipv4Addr::LOCALHOST, 1).into()).unwrap();
    let expected = if cfg!(target_os = "linux") {
        let limit = fs::read_to_string("/proc/sys/net/core/wmem_max").unwrap();
        2 * 262_144.min(limit.trim().parse().unwrap())
    } else {
        262_144
    };
    assert_eq!(socket.send_buffer_size().unwrap(), expected);
}

#[tokio::test]
async fn inv_7_no_error_or_debug_holds_an_address_a_path_or_a_key() {
    let dir = Dir::new();
    let (listener, port) = listen();
    drop(listener);
    let connector = connector(port, dir.daemon(), dir.uid());
    let error = connector.connect().await.err().unwrap();
    assert_eq!(error.to_string(), "no connection to the vault");
    let mut texts = vec![format!("{error:?}"), format!("{connector:?}")];
    for step in [
        Step::Vault,
        Step::Daemon,
        Step::DaemonUid,
        Step::Stream,
        Step::Sign(SignFailed::Late),
        Step::Handshake,
    ] {
        texts.push(format!("{step} {step:?} {:?}", io::Error::from(step)));
    }
    let path = dir.0.to_str().unwrap();
    for text in &texts {
        for secret in ["127.0.0.1", &port.to_string(), path, "[48, "] {
            assert!(!text.contains(secret), "{text}");
        }
    }
    assert_eq!(texts[1], "Vault(..)");
}

/// The length of `of`, in two bytes, behind `head`.
fn sized(head: &[u8], body: &[u8]) -> Vec<u8> {
    let length = u16::try_from(body.len()).unwrap().to_be_bytes();
    [head, &length, body].concat()
}

/// The versions in the extension `supported_versions` of a `ClientHello` without its record header.
fn versions(hello: &[u8]) -> Vec<u8> {
    let take = |at: &mut usize, size: usize| {
        let length = hello[*at..*at + size]
            .iter()
            .fold(0, |all, &byte| all * 256 + usize::from(byte));
        *at += size + length;
        &hello[*at - length..*at]
    };
    // The type, the length, the version and the random value.
    let mut at = 1 + 3 + 2 + 32;
    take(&mut at, 1);
    take(&mut at, 2);
    take(&mut at, 1);
    let extensions = take(&mut at, 2);
    let mut at = 0;
    while at < extensions.len() {
        let kind = [extensions[at], extensions[at + 1]];
        let length = usize::from(u16::from_be_bytes([extensions[at + 2], extensions[at + 3]]));
        if kind == [0, 43] {
            return extensions[at + 5..at + 4 + length].to_vec();
        }
        at += 4 + length;
    }
    panic!("no supported_versions");
}

/// One TLS record: its type and what is in it. None at the end.
fn record(tcp: &mut BlockingTcp) -> Option<(u8, Vec<u8>)> {
    let mut head = [0; 5];
    tcp.read_exact(&mut head).ok()?;
    let mut body = vec![0; usize::from(u16::from_be_bytes([head[3], head[4]]))];
    tcp.read_exact(&mut body).ok()?;
    Some((head[0], body))
}

#[tokio::test]
async fn inv_9_the_connector_speaks_tls_1_3_and_nothing_older() {
    let dir = Dir::new();
    let keyd = Keyd::start(&dir.daemon(), Answers::Signs);
    let (listener, port) = listen();
    let vault = thread::spawn(move || {
        let mut tcp = accept(&listener);
        let (kind, hello) = record(&mut tcp).unwrap();
        assert_eq!((kind, hello[0]), (22, 1));
        assert_eq!(versions(&hello), [3, 4]);
        // A hello of TLS 1.2 by hand (RFC 5246, 7.4.1): version, random, no session, the suite 0xc02b, no compression.
        let body = [&[3, 3][..], &[7; 32], &[0], b"\xc0\x2b\x00"].concat();
        let message = sized(&[2, 0], &body);
        tcp.write_all(&sized(&[22, 3, 3], &message)).unwrap();
        // An alert and no more: no `Hello` goes out.
        while let Some((kind, _)) = record(&mut tcp) {
            assert_ne!(kind, 23);
        }
    });
    let connector = connector(port, dir.daemon(), dir.uid());
    let error = connector.connect().await.err().unwrap();
    assert_eq!(step(&error), Step::Handshake);
    assert_eq!(keyd.gone(), Vec::<u8>::new());
    vault.join().unwrap();
}

/// A vault that asks for a certificate and offers another scheme than Ed25519.
#[derive(Debug)]
struct OtherScheme;

impl ClientCertVerifier for OtherScheme {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: rustls::pki_types::UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, Error> {
        Err(PeerIncompatible::Tls12NotOffered.into())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, Error> {
        Err(PeerIncompatible::Tls12NotOffered.into())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

#[tokio::test]
async fn inv_9_a_vault_that_does_not_offer_ed25519_gets_no_signature() {
    let dir = Dir::new();
    let keyd = Keyd::start(&dir.daemon(), Answers::Signs);
    let (listener, port) = listen();
    let vault = thread::spawn(move || {
        let shows = Arc::new(CertifiedKey::new(vec![cert(VAULT)], key(VAULT)));
        let config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
            .with_protocol_versions(&[&TLS13])
            .unwrap()
            .with_client_cert_verifier(Arc::new(OtherScheme))
            .with_cert_resolver(Arc::new(SingleCertAndKey::from(shows)));
        let refused = handshake(accept(&listener), Arc::new(config))
            .err()
            .unwrap();
        let refused = refused.into_inner().unwrap().downcast::<Error>().unwrap();
        assert_eq!(*refused, Error::NoCertificatesPresented);
    });
    let connector = connector(port, dir.daemon(), dir.uid());
    // The handshake can end at the edge, and then no `Welcome` comes.
    if let Ok(mut stream) = attempt(&connector).await {
        stream.write_all(&HELLO).await.ok();
        stream.flush().await.ok();
        assert!(stream.read_exact(&mut [0; 6]).await.is_err());
    }
    assert_eq!(keyd.gone(), Vec::<u8>::new());
    vault.join().unwrap();
}

#[tokio::test]
async fn an_attempt_that_was_dropped_leaves_nothing_for_the_next() {
    let dir = Dir::new();
    let keyd = Keyd::start(&dir.daemon(), Answers::Signs);
    let (listener, port) = listen();
    let vault = thread::spawn(move || {
        end(&mut accept(&listener));
        let mut tls = handshake(accept(&listener), good_vault()).unwrap();
        greet(&mut tls);
        end(&mut tls);
    });
    let connector = connector(port, dir.daemon(), dir.uid());
    assert!(
        timeout(Duration::from_millis(500), connector.connect())
            .await
            .is_err()
    );
    // Far below the stand-in's own limit: a `Handed` that is not dropped keeps the connection.
    assert_eq!(keyd.gone_within(Duration::from_secs(5)), Vec::<u8>::new());
    let mut stream = attempt(&connector).await.unwrap();
    welcomed(&mut stream).await;
    assert_eq!(keyd.gone().len(), REQUEST);
    assert_eq!(keyd.connections.load(Ordering::SeqCst), 2);
    drop(stream);
    vault.join().unwrap();
}
