//! "rustls signer over IPC" (B11.6): a `rustls` server that owns no key, and a client that pins the daemon's public
//! key. Raw public keys, so no certificate is needed. A handshake with a certificate is owed by card T12c2.

use std::path::Path;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls13_signature_with_raw_key};
use rustls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::server::AlwaysResolvesServerRawPublicKeys;
use rustls::sign::{CertifiedKey, SigningKey};
use rustls::{
    CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct, Error, NamedGroup,
    ServerConfig, ServerConnection, SignatureAlgorithm, version,
};

use super::*;
use crate::key::tests::{ED25519, KINDS, Kind, signed_bytes};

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
        let mut head = [0; 3];
        stream.read_exact(&mut head)?;
        assert_eq!(head[0], 0);
        let mut signature = vec![0; u16::from_be_bytes([head[1], head[2]]).into()];
        stream.read_exact(&mut signature)?;
        Ok(signature)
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

/// One handshake with a client that pins the key made from 7. Gives the group that it chose.
fn shake(kind: Kind, signer: Remote) -> Result<NamedGroup, Error> {
    let provider = Arc::new(default_provider());
    let spki = kind.spki(7);
    let pinned = Pinned {
        spki: spki.clone(),
        algorithms: provider.signature_verification_algorithms,
    };
    let client = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(pinned))
        .with_no_client_auth();
    let certified = CertifiedKey::new(vec![CertificateDer::from(spki)], Arc::new(signer));
    let resolver = AlwaysResolvesServerRawPublicKeys::new(Arc::new(certified));
    let server = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&version::TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(resolver));
    let name = ServerName::try_from("edge.test").unwrap();
    let mut client = ClientConnection::new(Arc::new(client), name)?;
    let mut server = ServerConnection::new(Arc::new(server))?;
    for _ in 0..3 {
        pass!(client, server);
        pass!(server, client);
    }
    assert!(!client.is_handshaking() && !server.is_handshaking());
    assert_eq!(
        client.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    Ok(client.negotiated_key_exchange_group().unwrap().name())
}

fn daemon(kind: Kind, seed: u8) -> Running {
    start_with(TestFrames, kind.load(seed), FakeAudit::default(), |_| {})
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
