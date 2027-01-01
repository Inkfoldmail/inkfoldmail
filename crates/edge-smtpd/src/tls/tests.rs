//! The daemon is a stand-in thread on a Unix socket with a disposable key made here. The clock is the real one: the
//! signer waits on socket timeouts.

use std::io::{self, Read, Write};
use std::net::Ipv4Addr;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{UnixListener, UnixStream as DaemonStream};
use std::path::Path;
use std::sync::Mutex;
use std::time::Instant as Clock;

use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls13_signature};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::ServerSessionMemoryCache;
use rustls::sign::SigningKey;
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error, HandshakeKind, NamedGroup,
    SignatureScheme,
};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio::time::sleep;
use tokio_rustls::{TlsConnector, client, server};

use super::*;
use crate::session::tests::fakes::{PEER, Run, settings};
use crate::session::tests::log;

/// Long enough for every test in which nobody is late.
const LONG: Duration = Duration::from_secs(20);

/// A P-256 key in PKCS #8: T13's header, then 32 bytes.
fn key() -> Arc<dyn SigningKey> {
    let header = "3041020100301306072a8648ce3d020106082a8648ce3d030107042730250201010420";
    let digits = header.as_bytes().chunks(2);
    let mut der: Vec<u8> = digits
        .map(|two| u8::from_str_radix(str::from_utf8(two).unwrap(), 16).unwrap())
        .collect();
    der.extend([7; 32]);
    let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der));
    default_provider()
        .key_provider
        .load_private_key(der)
        .unwrap()
}

pub fn leaf() -> CertificateDer<'static> {
    let key = key();
    let spki = key.public_key().unwrap();
    let der = inkfold_testkit::certificate(&spki, ["260101000000Z", "360101000000Z"]);
    CertificateDer::from(der)
}

/// What the daemon does with one connection.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Does {
    Signs,
    /// It answers that it has had too many requests.
    Refuses,
    /// It reads the request and never answers.
    Silent,
}

/// One connection, once it has ended: the request, and whatever came behind it.
#[derive(Clone, Default)]
pub struct Connection {
    request: Vec<u8>,
    after: Vec<u8>,
}

/// The stand-in for `edge-keyd`.
#[derive(Clone, Default)]
pub struct Daemon {
    asked: Arc<AtomicUsize>,
    ended: Arc<Mutex<Vec<Connection>>>,
}

impl Daemon {
    /// The connection with number `n` does `does[n]`, and every later one signs.
    pub fn start(path: &Path, does: &'static [Does]) -> Self {
        let listener = UnixListener::bind(path).unwrap();
        let daemon = Self::default();
        let stand_in = daemon.clone();
        thread::spawn(move || {
            for (number, stream) in listener.incoming().enumerate() {
                let does = does.get(number).copied().unwrap_or(Does::Signs);
                let stand_in = stand_in.clone();
                thread::spawn(move || stand_in.serve(stream.unwrap(), does));
            }
        });
        daemon
    }

    fn serve(&self, mut stream: DaemonStream, does: Does) {
        // The other side may have closed already, and then the reads end at once.
        drop(stream.set_read_timeout(Some(LONG)));
        let mut connection = Connection::default();
        // Whatever came, also less than a header: no byte is lost.
        let mut head = Vec::new();
        drop((&mut stream).take(4).read_to_end(&mut head));
        if let Ok(length) = <[u8; 4]>::try_from(&*head) {
            let length = usize::try_from(u32::from_be_bytes(length)).unwrap();
            assert!(length < 100, "no header");
            let mut body = vec![0; length];
            stream.read_exact(&mut body).unwrap();
            connection.request = [&head[..], &body].concat();
            self.asked.fetch_add(1, Ordering::SeqCst);
            if does == Does::Signs {
                stream.write_all(&signature(&body)).unwrap();
            } else if does == Does::Refuses {
                stream.write_all(&[0, 0, 0, 2, 0x9f, 2]).unwrap();
            }
        } else {
            connection.after = head;
        }
        // Up to the close of the other side. A reset is a close too.
        let mut part = [0; 256];
        loop {
            match stream.read(&mut part) {
                Ok(0) => break,
                Ok(count) => connection.after.extend(&part[..count]),
                Err(error) if error.kind() == io::ErrorKind::ConnectionReset => break,
                Err(error) => panic!("the connection did not end: {error}"),
            }
        }
        self.ended.lock().unwrap().push(connection);
    }

    async fn asked(&self, times: usize) {
        let start = Clock::now();
        while self.asked.load(Ordering::SeqCst) < times {
            assert!(start.elapsed() < LONG / 2, "the daemon is not asked");
            sleep(Duration::from_millis(5)).await;
        }
    }

    /// Waits for so many connections to end. None of them brought a second request.
    pub async fn ended(&self, connections: usize) -> Vec<Vec<u8>> {
        let start = Clock::now();
        loop {
            let ended = self.ended.lock().unwrap().clone();
            if ended.len() >= connections {
                assert_eq!(ended.len(), connections);
                assert!(ended.iter().all(|one| one.after.is_empty()));
                return ended.into_iter().map(|one| one.request).collect();
            }
            assert!(start.elapsed() < LONG / 2, "a connection stays open");
            sleep(Duration::from_millis(5)).await;
        }
    }
}

/// `TlsSignature` over what the daemon builds itself (SCR-051, section 7). `body` is `SignTls`.
fn signature(body: &[u8]) -> Vec<u8> {
    let hash = &body[4..];
    let mut message = vec![0x20; 64];
    message.extend(b"TLS 1.3, server CertificateVerify\0");
    message.extend(hash);
    let offered = [SignatureScheme::ECDSA_NISTP256_SHA256];
    let signed = key().choose_scheme(&offered).unwrap();
    let signed = signed.sign(&message).unwrap();
    let length = u8::try_from(signed.len()).unwrap();
    assert!(length < 0x80);
    let mut answer = u32::from(length + 2).to_be_bytes().to_vec();
    answer.extend([0x91, length]);
    answer.extend(signed);
    answer
}

/// A directory of this test's own, short enough for the path of a socket.
struct Place(PathBuf);

impl Place {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let place = Self(format!("/tmp/t12c2a-{}-{number}", std::process::id()).into());
        std::fs::create_dir(&place.0).unwrap();
        place
    }

    /// The user of this process, which made the directory.
    fn uid(&self) -> u32 {
        std::fs::metadata(&self.0).unwrap().uid()
    }

    fn socket(&self) -> PathBuf {
        self.0.join("socket")
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        drop(std::fs::remove_dir_all(&self.0));
    }
}

pub fn setup(path: PathBuf, uid: u32) -> Setup {
    Setup {
        chain: vec![leaf()],
        path,
        uid,
        signer_limit: LONG,
        handshake_limit: LONG,
        refused: AtomicUsize::new(0),
    }
}

/// Takes exactly the one leaf, and checks the handshake's signature with it.
#[derive(Debug)]
pub struct Pinned {
    pub schemes: Vec<SignatureScheme>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if *end_entity == leaf() {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(CertificateError::UnknownIssuer.into())
        }
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("TLS 1.2".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, signed, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}

/// A TLS 1.3 client with the session store that `rustls` gives it.
pub fn client_config(groups: Option<NamedGroup>, schemes: Option<SignatureScheme>) -> ClientConfig {
    let mut provider = default_provider();
    provider
        .kx_groups
        .retain(|group| groups.is_none_or(|only| group.name() == only));
    let algorithms = provider.signature_verification_algorithms;
    let pinned = Pinned {
        schemes: schemes.map_or_else(|| algorithms.supported_schemes(), |only| vec![only]),
        algorithms,
    };
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(pinned))
        .with_no_client_auth();
    config.resumption = Resumption::in_memory_sessions(8);
    config
}

async fn pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap());
    let (client, accepted) = tokio::join!(client, listener.accept());
    (client.unwrap(), accepted.unwrap().0)
}

async fn connect(
    config: &Arc<ClientConfig>,
    stream: TcpStream,
) -> io::Result<client::TlsStream<TcpStream>> {
    let name = ServerName::try_from("edge.test").unwrap();
    TlsConnector::from(Arc::clone(config))
        .connect(name, stream)
        .await
}

type Shaken = (
    Option<server::TlsStream<TcpStream>>,
    io::Result<client::TlsStream<TcpStream>>,
);

/// One `ready` and `upgrade`, against this client.
async fn shake(setup: &Arc<Setup>, client: &Arc<ClientConfig>) -> Shaken {
    let mut tls = Tls::new(Arc::clone(setup));
    assert!(tls.ready().await);
    let (ours, theirs) = pair().await;
    tokio::join!(tls.upgrade(theirs), connect(client, ours))
}

/// A byte from the server: the client then has read what came after the handshake, and tickets would be in it.
async fn pass(server: &mut (impl AsyncWrite + Unpin), client: &mut (impl AsyncRead + Unpin)) {
    server.write_all(b"x").await.unwrap();
    server.flush().await.unwrap();
    assert_eq!(client.read_u8().await.unwrap(), b'x');
}

pub fn runtime() -> tokio::runtime::Runtime {
    // One thread: the stricter case.
    let mut builder = tokio::runtime::Builder::new_current_thread();
    builder.enable_all().build().unwrap()
}

#[test]
fn a_handshake_with_the_key_in_the_daemon() {
    let place = Place::new();
    let daemon = Daemon::start(&place.socket(), &[]);
    let setup = Arc::new(setup(place.socket(), place.uid()));
    runtime().block_on(async {
        for (only, expected) in [
            (None, NamedGroup::X25519MLKEM768),
            (Some(NamedGroup::X25519), NamedGroup::X25519),
        ] {
            let client = Arc::new(client_config(only, None));
            let (server, client) = shake(&setup, &client).await;
            let (mut server, mut client) = (server.unwrap(), client.unwrap());
            let group = client.get_ref().1.negotiated_key_exchange_group().unwrap();
            assert_eq!(group.name(), expected);
            pass(&mut server, &mut client).await;
            client.write_all(b"y").await.unwrap();
            client.flush().await.unwrap();
            assert_eq!(server.read_u8().await.unwrap(), b'y');
        }
        for request in daemon.ended(2).await {
            assert_eq!(request[4..8], [0x11, 0x83, 0x08, 48]);
        }
    });
}

#[test]
fn no_ticket_and_no_resumption() {
    let place = Place::new();
    let daemon = Daemon::start(&place.socket(), &[]);
    let setup = Arc::new(setup(place.socket(), place.uid()));
    let asking = || {
        let stream = DaemonStream::connect(place.socket()).unwrap();
        let signer = LinkSigner::new(stream, LONG, Clock::now() + LONG);
        config(vec![leaf()], signer).unwrap()
    };
    let built = asking();
    assert_eq!(built.send_tls13_tickets, 0);
    assert_eq!(built.max_tls13_tickets, 0);
    assert!(!built.session_storage.can_cache());
    assert_eq!(built.max_early_data_size, 0);

    runtime().block_on(async {
        // The one that asked nothing.
        drop(built);
        daemon.ended(1).await;
        let client = Arc::new(client_config(None, None));
        for connections in 2..=3 {
            let (server, client) = shake(&setup, &client).await;
            let (mut server, mut client) = (server.unwrap(), client.unwrap());
            pass(&mut server, &mut client).await;
            let session = client.get_ref().1;
            assert_eq!(session.tls13_tickets_received(), 0);
            assert_eq!(session.handshake_kind(), Some(HandshakeKind::Full));
            drop((server, client));
            let requests = daemon.ended(connections).await;
            assert!(!requests[connections - 1].is_empty(), "no second signature");
        }

        // A server that gives tickets, and takes them: the client resumes there.
        let mut gives = asking();
        gives.send_tls13_tickets = 2;
        gives.max_tls13_tickets = 2;
        gives.session_storage = ServerSessionMemoryCache::new(8);
        let gives = TlsAcceptor::from(Arc::new(gives));
        for kind in [HandshakeKind::Full, HandshakeKind::Resumed] {
            let (ours, theirs) = pair().await;
            let (server, client) = tokio::join!(gives.accept(theirs), connect(&client, ours));
            let (mut server, mut client) = (server.unwrap(), client.unwrap());
            pass(&mut server, &mut client).await;
            assert_eq!(client.get_ref().1.handshake_kind(), Some(kind));
        }
        // Its ticket is worth nothing here: a full handshake, and a signature.
        let (server, client) = shake(&setup, &client).await;
        let (mut server, mut client) = (server.unwrap(), client.unwrap());
        pass(&mut server, &mut client).await;
        let session = client.get_ref().1;
        assert_eq!(session.handshake_kind(), Some(HandshakeKind::Full));
        assert_eq!(session.tls13_tickets_received(), 0);
    });
}

/// A `ClientHello` of TLS 1.2 by hand (RFC 5246, 7.4.1.2): one cipher suite of ECDSA, P-256, and no
/// `supported_versions`.
fn old_hello() -> Vec<u8> {
    let extensions = [
        // supported_groups: secp256r1.
        &[0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x17][..],
        // signature_algorithms: ecdsa_secp256r1_sha256.
        &[0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x04, 0x03],
    ]
    .concat();
    let body = [
        &[0x03, 0x03][..],
        &[0x42; 32],
        // No session id; TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256; no compression.
        &[0x00, 0x00, 0x02, 0xc0, 0x2b, 0x01, 0x00],
        &[0x00, u8::try_from(extensions.len()).unwrap()],
        &extensions,
    ]
    .concat();
    let length = u8::try_from(body.len()).unwrap();
    let hello = [&[0x01, 0x00, 0x00, length][..], &body].concat();
    [&[0x16, 0x03, 0x01, 0x00, length + 4][..], &hello].concat()
}

#[test]
fn tls_1_2_and_another_scheme_are_not_served() {
    let place = Place::new();
    let daemon = Daemon::start(&place.socket(), &[]);
    let setup = Arc::new(setup(place.socket(), place.uid()));
    runtime().block_on(async {
        let mut tls = Tls::new(Arc::clone(&setup));
        assert!(tls.ready().await);
        let (mut ours, theirs) = pair().await;
        ours.write_all(&old_hello()).await.unwrap();
        assert!(tls.upgrade(theirs).await.is_none());
        let mut said = Vec::new();
        ours.read_to_end(&mut said).await.unwrap();
        // An alert, `protocol_version`, and nothing else.
        assert_eq!(said, [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46]);

        let other = client_config(None, Some(SignatureScheme::ED25519));
        let (server, client) = shake(&setup, &Arc::new(other)).await;
        assert!(server.is_none() && client.is_err());
        assert_eq!(daemon.ended(2).await, [Vec::<u8>::new(), Vec::new()]);
    });
}

/// A plain client: a line out, a whole reply in.
struct Smtp<S>(BufReader<S>);

impl<S: AsyncRead + AsyncWrite + Unpin> Smtp<S> {
    async fn reply(&mut self) -> String {
        let mut reply = String::new();
        loop {
            let start = reply.len();
            assert_ne!(self.0.read_line(&mut reply).await.unwrap(), 0, "{reply}");
            if reply.as_bytes().get(start + 3) != Some(&b'-') {
                return reply;
            }
        }
    }

    async fn say(&mut self, bytes: &str) -> String {
        self.0.write_all(bytes.as_bytes()).await.unwrap();
        self.0.flush().await.unwrap();
        self.reply().await
    }

    async fn expect(&mut self, bytes: &str, code: &str) -> String {
        let reply = self.say(bytes).await;
        assert!(reply.starts_with(code), "{bytes}: {reply}");
        reply
    }
}

/// A session of `serve` on loopback, with a `Tls` of its own, up to its greeting.
async fn session(setup: &Arc<Setup>) -> (Smtp<TcpStream>, JoinHandle<()>) {
    let (ours, theirs) = pair().await;
    let mut tls = Tls::new(Arc::clone(setup));
    let served = tokio::spawn(async move {
        Run::new()
            .serve_from(&settings(), PEER, theirs, &mut tls)
            .await;
    });
    let mut client = Smtp(BufReader::new(ours));
    assert!(client.reply().await.starts_with("220 "));
    (client, served)
}

async fn begin_tls(client: &mut Smtp<TcpStream>) {
    client.expect("EHLO client.example\r\n", "250").await;
    client.expect("STARTTLS\r\n", "220 ").await;
}

async fn message(client: &mut Smtp<client::TlsStream<TcpStream>>) {
    client
        .expect("MAIL FROM:<a@example.org>\r\n", "250 2.1.0")
        .await;
    client
        .expect("RCPT TO:<b@example.com>\r\n", "250 2.1.5")
        .await;
    client.expect("DATA\r\n", "354 ").await;
    client.expect("Hi\r\n.\r\n", "250 2.6.0").await;
}

/// Cases 20 to 22 of the swaks list.
#[test]
fn a_whole_session_with_starttls() {
    let place = Place::new();
    let _daemon = Daemon::start(&place.socket(), &[]);
    let setup = Arc::new(setup(place.socket(), place.uid()));
    runtime().block_on(async {
        let (mut plain, served) = session(&setup).await;
        let offered = plain.expect("EHLO client.example\r\n", "250").await;
        assert!(offered.contains("STARTTLS") && !offered.contains("REQUIRETLS"));
        plain
            .expect("MAIL FROM:<a@example.org> REQUIRETLS\r\n", "555 5.5.4")
            .await;
        plain.expect("STARTTLS\r\n", "220 ").await;
        let client = Arc::new(client_config(None, None));
        let secure = connect(&client, plain.0.into_inner()).await.unwrap();
        let mut secure = Smtp(BufReader::new(secure));
        secure
            .expect("MAIL FROM:<a@example.org>\r\n", "503 5.5.1")
            .await;
        let offered = secure.expect("EHLO client.example\r\n", "250").await;
        assert!(offered.contains("REQUIRETLS") && !offered.contains("STARTTLS"));
        secure.expect("STARTTLS\r\n", "503 5.5.1").await;
        message(&mut secure).await;
        secure
            .expect("MAIL FROM:<a@example.org> REQUIRETLS\r\n", "250 2.1.0")
            .await;
        secure.expect("QUIT\r\n", "221 ").await;
        served.await.unwrap();
    });
}

/// Row 37: no handshake, and the daemon's connection ends without a byte.
#[test]
fn bytes_behind_starttls_close_the_session() {
    let place = Place::new();
    let daemon = Daemon::start(&place.socket(), &[]);
    let setup = Arc::new(setup(place.socket(), place.uid()));
    runtime().block_on(async {
        let (mut client, served) = session(&setup).await;
        client.expect("EHLO client.example\r\n", "250").await;
        client.expect("STARTTLS\r\nNOOP\r\n", "554 5.5.1").await;
        served.await.unwrap();
        assert_eq!(daemon.ended(1).await, [Vec::<u8>::new()]);
    });
}

/// Case 23, and every other reason why TLS cannot start now: row 14, and the session goes on.
#[test]
fn starttls_without_a_daemon_of_ours_or_a_certificate_is_454() {
    let place = Place::new();
    let daemon = Daemon::start(&place.socket(), &[]);
    let no_daemon = setup(place.0.join("absent"), place.uid());
    let other_user = setup(place.socket(), place.uid() + 1);
    let mut no_certificate = setup(place.socket(), place.uid());
    no_certificate.chain.clear();
    runtime().block_on(async {
        for setup in [no_daemon, other_user, no_certificate] {
            let (mut client, served) = session(&Arc::new(setup)).await;
            client.expect("EHLO client.example\r\n", "250").await;
            client.expect("STARTTLS\r\n", "454 4.7.0").await;
            client.expect("NOOP\r\n", "250").await;
            client.expect("QUIT\r\n", "221 ").await;
            served.await.unwrap();
        }
        // Only the daemon of another user was connected to, and it got no byte.
        assert_eq!(daemon.ended(1).await, [Vec::<u8>::new()]);
    });
}

#[test]
fn other_sessions_go_on_while_a_signer_waits() {
    let place = Place::new();
    let daemon = Daemon::start(&place.socket(), &[Does::Silent]);
    let mut setup = setup(place.socket(), place.uid());
    setup.signer_limit = Duration::from_secs(5);
    let setup = Arc::new(setup);
    runtime().block_on(async {
        let client = Arc::new(client_config(None, None));
        let (mut first, first_served) = session(&setup).await;
        begin_tls(&mut first).await;
        let start = Clock::now();
        let waiting = tokio::spawn({
            let client = Arc::clone(&client);
            async move { connect(&client, first.0.into_inner()).await }
        });
        daemon.asked(1).await;

        let (mut second, second_served) = session(&setup).await;
        begin_tls(&mut second).await;
        let secure = connect(&client, second.0.into_inner()).await.unwrap();
        let mut secure = Smtp(BufReader::new(secure));
        secure.expect("EHLO client.example\r\n", "250").await;
        message(&mut secure).await;
        secure.expect("QUIT\r\n", "221 ").await;
        second_served.await.unwrap();
        let (mut third, third_served) = session(&setup).await;
        third.expect("QUIT\r\n", "221 ").await;
        third_served.await.unwrap();
        // A handshake on the runtime's thread would have held these for the first one's 5 seconds.
        assert!(start.elapsed() < Duration::from_secs(4));
        assert!(!waiting.is_finished());

        // Closed, with no reply.
        assert!(waiting.await.unwrap().is_err());
        first_served.await.unwrap();
        assert!(start.elapsed() >= Duration::from_secs(4));
    });
}

#[test]
fn a_client_that_stops_or_leaves_ends_the_thread_of_its_handshake() {
    let place = Place::new();
    let daemon = Daemon::start(&place.socket(), &[]);
    runtime().block_on(async {
        for (limit, leaves) in [(Duration::from_millis(500), false), (LONG, true)] {
            let mut setup = setup(place.socket(), place.uid());
            setup.handshake_limit = limit;
            let mut tls = Tls::new(Arc::new(setup));
            assert!(tls.ready().await);
            let (mut ours, theirs) = pair().await;
            // The start of a record, and no more.
            ours.write_all(&[0x16, 0x03, 0x01, 0x01, 0x00, 0x01])
                .await
                .unwrap();
            let stays = (!leaves).then_some(ours);
            let start = Clock::now();
            // A handshake with no end fails here, and does not hang.
            let upgraded = timeout(Duration::from_secs(10), tls.upgrade(theirs)).await;
            assert!(upgraded.expect("the handshake has no end").is_none());
            assert!(start.elapsed() < Duration::from_secs(5));
            drop(stays);
        }
        assert_eq!(daemon.ended(2).await, [Vec::<u8>::new(), Vec::new()]);
    });
}

#[test]
fn a_refused_signature_ends_the_handshake() {
    let place = Place::new();
    let daemon = Daemon::start(&place.socket(), &[Does::Refuses]);
    let setup = Arc::new(setup(place.socket(), place.uid()));
    runtime().block_on(async {
        let (server, client) = shake(&setup, &Arc::new(client_config(None, None))).await;
        assert!(server.is_none() && client.is_err());
        assert!(!daemon.ended(1).await[0].is_empty(), "not asked");
    });
}

/// The session's own deadline drops the call: the thread must not wait for the handshake's end.
#[test]
fn a_session_that_stops_waiting_ends_the_thread() {
    let place = Place::new();
    let daemon = Daemon::start(&place.socket(), &[]);
    let setup = Arc::new(setup(place.socket(), place.uid()));
    runtime().block_on(async {
        let mut tls = Tls::new(Arc::clone(&setup));
        assert!(tls.ready().await);
        let (_client, theirs) = pair().await;
        let upgraded = timeout(Duration::from_millis(100), tls.upgrade(theirs)).await;
        assert!(upgraded.is_err());
        daemon.ended(1).await;
    });
}

/// Ruling 4b.
#[test]
fn the_signer_does_not_wait_past_the_end_of_the_handshake() {
    let place = Place::new();
    let daemon = Daemon::start(&place.socket(), &[Does::Silent]);
    let mut setup = setup(place.socket(), place.uid());
    setup.signer_limit = Duration::from_secs(5);
    setup.handshake_limit = Duration::from_secs(1);
    let setup = Arc::new(setup);
    runtime().block_on(async {
        let start = Clock::now();
        let (server, client) = shake(&setup, &Arc::new(client_config(None, None))).await;
        assert!(server.is_none() && client.is_err());
        daemon.ended(1).await;
        assert!(start.elapsed() < Duration::from_secs(4));
    });
}

#[test]
fn inv_7_no_path_certificate_hash_or_signature_in_what_is_shown() {
    log::install();
    let place = Place::new();
    let daemon = Daemon::start(&place.socket(), &[]);
    let marked = place.0.join("marked-path");
    let other_user = setup(place.socket(), place.uid() + 1);
    runtime().block_on(async {
        for setup in [setup(marked, place.uid()), other_user] {
            assert!(!Tls::new(Arc::new(setup)).ready().await);
        }
        daemon.ended(1).await;
    });
    let stream = DaemonStream::connect(place.socket()).unwrap();
    let signer = LinkSigner::new(stream, LONG, Clock::now() + LONG);
    assert_eq!(format!("{signer:?}"), "LinkSigner");
    let failed = signer
        .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
        .unwrap()
        .sign(b"marked text")
        .unwrap_err();
    assert!(!format!("{failed} {failed:?}").contains("marked"));
    let text = log::output();
    let ours: Vec<_> = text
        .lines()
        .filter(|line| line.contains("no TLS"))
        .collect();
    assert!(ours.len() >= 2, "{text}");
    for line in ours {
        assert!(
            !line.contains("marked") && !line.contains("t12c2a"),
            "{line}"
        );
    }
}

/// Ruling 4a. The limit on the number of a user's threads holds for the whole user, so the program is this test
/// program once more, which lowers its own.
#[cfg(target_os = "linux")]
#[test]
fn a_thread_that_the_system_refuses_is_454() {
    use std::process::Command;

    use rustix::process::{Resource, Rlimit, getrlimit, getuid, setrlimit};

    const PATH: &str = "T12C2A_PATH";
    let Some(path) = std::env::var_os(PATH) else {
        // Root is not held by the limit.
        assert!(
            !getuid().is_root(),
            "run this test as a user that is not root"
        );
        let place = Place::new();
        let daemon = Daemon::start(&place.socket(), &[]);
        let (_, module) = module_path!().split_once("::").unwrap();
        let test = format!("{module}::a_thread_that_the_system_refuses_is_454");
        let output = Command::new(std::env::current_exe().unwrap())
            .args([&*test, "--exact", "--nocapture"])
            .env(PATH, place.socket())
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let said = String::from_utf8_lossy(&output.stdout);
        assert!(said.contains("\nresult: refused\n"), "{output:?}");
        // The connection was made and dropped without a byte.
        runtime().block_on(async { assert_eq!(daemon.ended(1).await, [Vec::<u8>::new()]) });
        return;
    };
    log::install();
    let path = PathBuf::from(path);
    let uid = std::fs::metadata(&path).unwrap().uid();
    let setup = Arc::new(setup(path, uid));
    runtime().block_on(async {
        let (mut client, served) = session(&setup).await;
        client.expect("EHLO client.example\r\n", "250").await;
        let maximum = getrlimit(Resource::Nproc).maximum;
        let current = Some(1);
        setrlimit(Resource::Nproc, Rlimit { current, maximum }).unwrap();
        client.expect("STARTTLS\r\n", "454 4.7.0").await;
        client.expect("NOOP\r\n", "250").await;
        client.expect("QUIT\r\n", "221 ").await;
        served.await.unwrap();
    });
    assert_eq!(setup.refused.load(Ordering::Relaxed), 1);
    let text = log::output();
    let lines: Vec<_> = text
        .lines()
        .filter(|line| line.contains("refused a thread"))
        .collect();
    assert_eq!(lines.len(), 1, "{text}");
    assert!(lines[0].contains("refused=\"1\""), "{text}");
    println!("\nresult: refused");
}

/// Card T12c5b1, test 7: the line of a failed handshake, at most once a minute, with nothing of the connection.
#[test]
fn inv_7_failed_handshakes_write_one_fixed_line_a_minute() {
    log::install();
    let place = Place::new();
    let _daemon = Daemon::start(&place.socket(), &[]);
    let setup = Arc::new(setup(place.socket(), place.uid()));
    runtime().block_on(async {
        for _ in 0..3 {
            let mut tls = Tls::new(Arc::clone(&setup));
            assert!(tls.ready().await);
            let (mut ours, theirs) = pair().await;
            ours.write_all(&old_hello()).await.unwrap();
            assert!(tls.upgrade(theirs).await.is_none());
        }
    });
    let output = log::output();
    let lines: Vec<_> = output
        .lines()
        .filter(|line| line.contains("handshake"))
        .collect();
    let [line] = &*lines else {
        panic!("not one line: {lines:?}");
    };
    let (_, line) = line.split_once(" level=").unwrap();
    assert_eq!(
        line,
        "\"WARN\" program=\"edge-smtpd\" message=\"a TLS handshake failed\""
    );
}

#[test]
fn the_line_is_due_again_a_minute_after_the_last_one() {
    let last = Mutex::new(None);
    let start = tokio::time::Instant::now();
    let at = |seconds| start + Duration::from_secs(seconds);
    for (seconds, expected) in [
        (0, true),
        (1, false),
        (59, false),
        (60, true),
        (61, false),
        (119, false),
        (120, true),
    ] {
        assert_eq!(due(&last, at(seconds)), expected, "{seconds}");
    }
}
