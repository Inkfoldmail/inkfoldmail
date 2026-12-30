//! "rustls signer over IPC" (B11.6): a `rustls` server that owns no key, and a client that pins the daemon's public
//! key. Raw public keys, so no certificate is needed. A handshake with a certificate is owed by card T12c2.

use std::path::Path;

use rustls::client::AlwaysResolvesClientRawPublicKeys;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs::cipher_suite::{TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384};
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls13_signature_with_raw_key};
use rustls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{AlwaysResolvesServerRawPublicKeys, NoServerSessionStorage};
use rustls::sign::{CertifiedKey, SigningKey};
use rustls::{
    CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct, DistinguishedName,
    Error, HandshakeKind, NamedGroup, ServerConfig, ServerConnection, SignatureAlgorithm, version,
};

use super::link::link_frame;
use super::*;
use crate::key::LinkKey;
use crate::key::tests::{ED25519, KINDS, Kind, client_bytes, signed_bytes};

/// The caller's side. It strips the 98 fixed bytes and sends the hash.
#[derive(Clone, Debug)]
struct Remote {
    scheme: SignatureScheme,
    path: PathBuf,
    deadline: Duration,
}

impl Remote {
    fn new(kind: Kind, path: &Path) -> Self {
        Self {
            scheme: kind.scheme,
            path: path.to_owned(),
            deadline: LONG,
        }
    }

    fn ask(&self, hash: &[u8]) -> io::Result<Vec<u8>> {
        let mut stream = std::os::unix::net::UnixStream::connect(&self.path)?;
        stream.set_read_timeout(Some(self.deadline))?;
        stream.write_all(&frame(self.scheme.into(), hash))?;
        match read_reply(&mut stream)? {
            Reply::Signature(signature) => Ok(signature),
            other => panic!("{other:?}"),
        }
    }
}

impl SigningKey for Remote {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&self.scheme)
            .then(|| Box::new(self.clone()) as _)
    }

    /// Only TLS 1.2 asks for it.
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::Unknown(0)
    }
}

impl Signer for Remote {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let hash = message
            .strip_prefix(&*signed_bytes(&[]))
            .ok_or_else(|| Error::General("not a TLS 1.3 server signature".into()))?;
        self.ask(hash)
            .map_err(|error| Error::General(format!("no signature: {error}")))
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

/// Takes the one public key that it holds, and no other.
#[derive(Debug)]
struct Pinned {
    spki: Vec<u8>,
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
        if **end_entity == *self.spki {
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
        let spki = SubjectPublicKeyInfoDer::from(cert.as_ref());
        verify_tls13_signature_with_raw_key(message, &spki, signed, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

/// Hands every byte of one side to the other.
macro_rules! pass {
    ($from:ident, $to:ident) => {
        let mut bytes = Vec::new();
        while $from.wants_write() {
            $from.write_tls(&mut bytes).unwrap();
        }
        let mut bytes = &*bytes;
        while !bytes.is_empty() {
            $to.read_tls(&mut bytes).unwrap();
            $to.process_new_packets()?;
        }
    };
}

/// A client that pins the key made from 7, with the session store that `rustls` gives it.
fn client_config(kind: Kind) -> Result<Arc<ClientConfig>, Error> {
    let provider = Arc::new(default_provider());
    let pinned = Pinned {
        spki: kind.spki(7),
        algorithms: provider.signature_verification_algorithms,
    };
    let client = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(pinned))
        .with_no_client_auth();
    Ok(Arc::new(client))
}

/// A server as `rustls` makes it: it gives tickets and takes them.
fn server_with_tickets(kind: Kind, signer: Remote) -> Result<ServerConfig, Error> {
    let spki = CertificateDer::from(kind.spki(7));
    let certified = CertifiedKey::new(vec![spki], Arc::new(signer));
    let resolver = AlwaysResolvesServerRawPublicKeys::new(Arc::new(certified));
    Ok(
        ServerConfig::builder_with_provider(Arc::new(default_provider()))
            .with_protocol_versions(&[&version::TLS13])?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(resolver)),
    )
}

/// The server of port 25: no ticket and no resumption (SCR-051, section 7).
fn server_config(kind: Kind, signer: Remote) -> Result<Arc<ServerConfig>, Error> {
    let mut server = server_with_tickets(kind, signer)?;
    server.send_tls13_tickets = 0;
    server.max_tls13_tickets = 0;
    server.session_storage = Arc::new(NoServerSessionStorage {});
    Ok(Arc::new(server))
}

/// One whole handshake. Gives the client's side of it.
fn connect(
    client: &Arc<ClientConfig>,
    server: &Arc<ServerConfig>,
) -> Result<ClientConnection, Error> {
    let name = ServerName::try_from("edge.test").unwrap();
    let mut client = ClientConnection::new(Arc::clone(client), name)?;
    let mut server = ServerConnection::new(Arc::clone(server))?;
    for _ in 0..3 {
        pass!(client, server);
        pass!(server, client);
    }
    assert!(!client.is_handshaking() && !server.is_handshaking());
    assert_eq!(
        client.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    Ok(client)
}

/// One handshake with a new client. Gives the group that it chose.
fn shake(kind: Kind, signer: Remote) -> Result<NamedGroup, Error> {
    let client = connect(&client_config(kind)?, &server_config(kind, signer)?)?;
    Ok(client.negotiated_key_exchange_group().unwrap().name())
}

/// Whether a handshake works with the daemon behind `path`, whose key is [`P256`] made from 7.
pub fn shakes(path: &Path) -> bool {
    shake(P256, Remote::new(P256, path)) == Ok(NamedGroup::X25519MLKEM768)
}

fn daemon(kind: Kind, seed: u8) -> Running {
    start_with(IpcFrames, kind.load(seed), FakeAudit::default(), |_| {})
}

#[test]
fn handshake_with_the_key_in_the_daemon() {
    for kind in KINDS {
        let running = daemon(kind, 7);
        let group = shake(kind, Remote::new(kind, &running.path));
        assert_eq!(group, Ok(NamedGroup::X25519MLKEM768), "{kind:?}");
        assert_eq!(running.outcomes(), [Outcome::Signed]);
    }
}

#[test]
fn handshake_without_a_ticket_and_the_second_asks_for_a_second_signature() {
    let running = daemon(P256, 7);
    let client = client_config(P256).unwrap();
    let server = server_config(P256, Remote::new(P256, &running.path)).unwrap();
    for signatures in 1..=2 {
        let connection = connect(&client, &server).unwrap();
        assert_eq!(connection.tls13_tickets_received(), 0);
        assert_eq!(connection.handshake_kind(), Some(HandshakeKind::Full));
        assert_eq!(running.outcomes(), vec![Outcome::Signed; signatures]);
    }
}

#[test]
fn handshake_with_a_ticket_of_another_server_asks_for_a_signature() {
    let (running, other) = (daemon(P256, 7), daemon(P256, 7));
    let client = client_config(P256).unwrap();
    let with_tickets = server_with_tickets(P256, Remote::new(P256, &other.path)).unwrap();
    let with_tickets = Arc::new(with_tickets);
    // The tickets are good: where they come from, the second handshake needs no signature.
    for kind in [HandshakeKind::Full, HandshakeKind::Resumed] {
        let connection = connect(&client, &with_tickets).unwrap();
        assert_eq!(connection.handshake_kind(), Some(kind));
        assert!(connection.tls13_tickets_received() > 0);
        assert_eq!(other.outcomes(), [Outcome::Signed]);
    }
    let server = server_config(P256, Remote::new(P256, &running.path)).unwrap();
    let connection = connect(&client, &server).unwrap();
    assert_eq!(connection.handshake_kind(), Some(HandshakeKind::Full));
    assert_eq!(connection.tls13_tickets_received(), 0);
    assert_eq!(running.outcomes(), [Outcome::Signed]);
}

#[test]
fn handshake_with_another_key_in_the_daemon_fails() {
    for kind in KINDS {
        let running = daemon(kind, 8);
        let refused = shake(kind, Remote::new(kind, &running.path));
        assert_eq!(refused, Err(CertificateError::BadSignature.into()));
        assert_eq!(running.outcomes(), [Outcome::Signed]);
    }
}

#[test]
fn handshake_with_a_daemon_that_never_answers_fails_in_time() {
    let running = start_with(NeverAnswers, ED25519.load(7), FakeAudit::default(), |_| {});
    let mut signer = Remote::new(ED25519, &running.path);
    signer.deadline = Duration::from_millis(100);
    let begun = Instant::now();
    let refused = shake(ED25519, signer).unwrap_err();
    assert!(refused.to_string().contains("no signature"), "{refused}");
    assert!(begun.elapsed() < LONG);
}

#[test]
fn a_message_that_is_not_a_tls_13_server_signature_never_leaves_the_caller() {
    let path = new_path();
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let signer = Remote::new(P256, &path);
    let client = [
        &[b' '; 64],
        &b"TLS 1.3, client CertificateVerify\0"[..],
        &HASH,
    ]
    .concat();
    // TLS 1.2 signs the two random values and the parameters of the key exchange.
    let tls_12 = [&[7; 64][..], &[3, 0, 23, 65], &[4; 65]].concat();
    for message in [client, tls_12] {
        assert!(signer.sign(&message).is_err());
        assert_eq!(listener.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
    }
    fs::remove_file(&path).unwrap();
}

/// Prints the time of one signature, for the limits (T13, OP-13).
#[test]
fn many_signatures_on_one_connection() {
    for kind in KINDS {
        let running = daemon(kind, 7);
        let mut client = running.connect();
        let begun = Instant::now();
        for _ in 0..1000 {
            let reply = client.ask(kind.scheme.into(), &HASH);
            assert!(matches!(reply, Reply::Signature(_)));
        }
        println!("{:?}: {:?} each", kind.scheme, begun.elapsed() / 1000);
    }
}

/// The client's side of the link. It strips the 98 fixed bytes, sends the hash, and notes its length.
#[derive(Clone, Debug)]
struct LinkRemote {
    path: PathBuf,
    hashes: Arc<Mutex<Vec<usize>>>,
}

impl SigningKey for LinkRemote {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SignatureScheme::ED25519)
            .then(|| Box::new(self.clone()) as _)
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ED25519
    }
}

impl Signer for LinkRemote {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let hash = message
            .strip_prefix(&*client_bytes(&[]))
            .ok_or_else(|| Error::General("not a TLS 1.3 client signature".into()))?;
        lock(&self.hashes).push(hash.len());
        let mut client = Client::connect(&self.path);
        client.send(&link_frame(hash));
        let answer = read_answer(&mut client.0, 69).ok().flatten();
        // Behind the length, the type and nothing else.
        let signature = answer.and_then(|answer| answer.get(5..).map(<[u8]>::to_vec));
        signature.ok_or_else(|| Error::General("no signature".into()))
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

impl ClientCertVerifier for Pinned {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        if **end_entity == *self.spki {
            Ok(ClientCertVerified::assertion())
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
        ServerCertVerifier::verify_tls13_signature(self, message, cert, signed)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

/// One handshake in which the server demands the client's key, as the vault will. `expected` is what it pins; the
/// client's side of the key is in the daemon behind `signer`.
fn shake_link(
    suite: rustls::SupportedCipherSuite,
    signer: LinkRemote,
    expected: Vec<u8>,
) -> Result<(), Error> {
    let mut provider = default_provider();
    provider.cipher_suites = vec![suite];
    let provider = Arc::new(provider);
    let algorithms = provider.signature_verification_algorithms;
    let own = provider
        .key_provider
        .load_private_key(rustls::pki_types::PrivatePkcs8KeyDer::from(ED25519.pkcs8(3)).into())?;
    let server_spki = ED25519.spki(3);
    let server_key = CertifiedKey::new(vec![CertificateDer::from(server_spki.clone())], own);
    let client_key = CertifiedKey::new(
        vec![CertificateDer::from(ED25519.spki(LINK_SEED))],
        Arc::new(signer),
    );
    let pins = |spki| Arc::new(Pinned { spki, algorithms });
    let client = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(pins(server_spki))
        .with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(Arc::new(
            client_key,
        ))));
    let server = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&version::TLS13])?
        .with_client_cert_verifier(pins(expected))
        .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(Arc::new(
            server_key,
        ))));
    connect(&Arc::new(client), &Arc::new(server)).map(|_| ())
}

#[test]
fn handshake_of_the_link_with_the_key_in_the_daemon() {
    let running = start_with(IpcFrames, P256.load(7), FakeAudit::default(), |settings| {
        std::mem::swap(&mut settings.edge_smtpd.uid, &mut settings.edge_spool.uid);
    });
    let signer = LinkRemote {
        path: running.path.clone(),
        hashes: Arc::default(),
    };
    for suite in [TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384] {
        let pinned = ED25519.spki(LINK_SEED);
        assert_eq!(shake_link(suite, signer.clone(), pinned), Ok(()));
    }
    assert_eq!(*lock(&signer.hashes), [32, 48]);
    assert_eq!(running.outcomes(), [Outcome::Signed; 2]);
    // The server expects another key: it refuses the client's before it looks at a signature.
    let other = shake_link(TLS13_AES_128_GCM_SHA256, signer, ED25519.spki(8));
    assert_eq!(other, Err(CertificateError::UnknownIssuer.into()));
    // The daemon holds another key than the client shows: the signature does not verify.
    let running = start_linked(
        SystemTime::now,
        IpcFrames,
        P256.load(7),
        LinkKey::load(ED25519.pkcs8(8)).unwrap(),
        no_domains(),
        FakeAudit::default(),
        |settings| std::mem::swap(&mut settings.edge_smtpd.uid, &mut settings.edge_spool.uid),
    );
    let signer = LinkRemote {
        path: running.path.clone(),
        hashes: Arc::default(),
    };
    let pinned = ED25519.spki(LINK_SEED);
    let other = shake_link(TLS13_AES_128_GCM_SHA256, signer, pinned);
    assert_eq!(other, Err(CertificateError::BadSignature.into()));
    assert_eq!(running.outcomes(), [Outcome::Signed]);
}
